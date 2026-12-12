#include <QtConcurrentRun>
#include <QDesktopServices>
#include <QDebug>
#include <QFile>
#include <QFileInfo>
#include <QCoreApplication>
#include <QGuiApplication>
#include <QClipboard>
#include <QAccessible>
#include <QActionGroup>
#include <QMenu>
#include <QDialog>
#include <QLineEdit>
#include <QStyle>
#include <QTimer>
#include <QPushButton>
#include <QLabel>
#include <QMessageBox>
#include <QScreen>
#include <QSysInfo>
#include <QHBoxLayout>
#include <QHash>
#include <QTemporaryDir>
#include <QVBoxLayout>
#include <QtAlgorithms>
#include <algorithm>
#include <memory>
#include <optional>
#include "infrastructure/settings/savedconnectionstore.h"

#include "mainwindow.h"
#include "presentation/appearance/applicationappearance.h"
#include "presentation/dialogs/networkpolicywindow.h"
#include "presentation/dialogs/connectiondetailsdialog.h"
#include "presentation/dialogs/applicationpreferencesdialog.h"
#include "presentation/widgets/alignedcheckbox.h"

#include "application/networkpolicysession.h"
#include "application/applicationconstants.h"
#include "application/defaultsettings.h"
#include "application/commandlineoptions.h"
#include "application/settingsmigrator.h"
#include "infrastructure/update/updatechecker.h"
#include "infrastructure/update/updateinstaller.h"
#include "presentation/coordinators/connectionuicontroller.h"
#include "presentation/i18n/applicationlanguage.h"
#include "presentation/presentationhelpers.h"
#include "ui_mainwindow.h"

using PresentationHelpers::PromptDialog;

namespace {
QString manualUpdateHint(const QString &version)
{
    QString reason;
    if (!UpdatePackage::isReleaseVersion(version))
        reason=MainWindow::tr("Preview and development builds require a manual download.");
    else if (UpdateInstaller::assetSuffix().isEmpty()) {
#ifdef Q_OS_WIN
        reason=MainWindow::tr("In-app updates require a Windows installation registered for this user.");
#elif defined(Q_OS_MACOS)
        reason=MainWindow::tr("In-app updates require an installed app in a writable folder.");
#else
        reason=MainWindow::tr("In-app updates require the installed Debian package, dpkg and pkexec.");
#endif
    } else {
        reason=MainWindow::tr("No matching installer with a verified download link and checksum was found.");
    }
    auto architecture=QSysInfo::buildCpuArchitecture();
    if (architecture=="x86_64") architecture="x64";
    return reason+"\n"+QSysInfo::prettyProductName()+" · "+architecture;
}

QString defaultConnectionLabel(const QSettings &settings)
{
    const auto server = settings.value("JustConnect/ServerAddress").toString().trimmed();
    if (server.isEmpty()) return MainWindow::tr("Unnamed connection");
    return DefaultSettings::matchesBuiltInServer(server) ? MainWindow::tr("Fudan") : server;
}

std::optional<QString> requestConnectionName(QWidget *parent,const QString &title,const QString &action,
    const QString &initial={},bool *reuseServer=nullptr)
{
    QDialog dialog(parent);
    dialog.setObjectName("connectionNameDialog");
    dialog.setWindowTitle(title);
    dialog.setMinimumWidth(qMin(400,dialog.screen()->availableGeometry().width()-32));
    auto *layout=new QVBoxLayout(&dialog);
    layout->setContentsMargins(26,24,26,24);
    layout->setSpacing(8);
    auto *label=new QLabel(MainWindow::tr("Connection name"),&dialog);
    label->setObjectName("connectionNameLabel");
    auto *name=new QLineEdit(initial,&dialog);
    name->setObjectName("connectionNameEdit");
    label->setBuddy(name);
    auto *hint=new QLabel(MainWindow::tr("Use letters, numbers, underscores or hyphens."),&dialog);
    hint->setObjectName("connectionNameHint");
    hint->setProperty("secondary",true);
    hint->setWordWrap(true);
    name->setAccessibleDescription(hint->text());
    layout->addWidget(label);
    layout->addWidget(name);
    layout->addWidget(hint);
    if (reuseServer) {
        auto *reuse=new AlignedCheckBox(MainWindow::tr("Use current server and sign-in method"),&dialog);
        reuse->setObjectName("reuseServerCheckBox");
        auto *scope=new QLabel(MainWindow::tr("Accounts, certificate settings and routing stay separate. Review them before connecting."),&dialog);
        scope->setProperty("secondary",true);
        scope->setWordWrap(true);
        scope->hide();
        reuse->setAccessibleDescription(scope->text());
        layout->addWidget(reuse);
        layout->addWidget(scope);
        QObject::connect(reuse,&QCheckBox::toggled,&dialog,[scope,reuseServer,&dialog](bool checked) {
            *reuseServer=checked;
            scope->setVisible(checked);
            dialog.layout()->activate();
            dialog.resize(dialog.width(),dialog.heightForWidth(dialog.width()));
        });
    }
    auto *cancel=new QPushButton(MainWindow::tr("Cancel"),&dialog);
    cancel->setObjectName("connectionNameCancel");
    cancel->setProperty("promptPrimary",false);
    auto *primary=new QPushButton(action,&dialog);
    primary->setObjectName("connectionNamePrimary");
    primary->setProperty("promptPrimary",true);
    primary->setDefault(true);
    auto *buttons=new QHBoxLayout;
    buttons->setSpacing(8);
    buttons->addStretch();
    buttons->addWidget(cancel);
    buttons->addWidget(primary);
    layout->addSpacing(8);
    layout->addLayout(buttons);
    QObject::connect(cancel,&QPushButton::clicked,&dialog,&QDialog::reject);
    QObject::connect(primary,&QPushButton::clicked,&dialog,&QDialog::accept);
    name->setFocus(Qt::OtherFocusReason);
    name->selectAll();
    dialog.ensurePolished();
    dialog.resize(dialog.minimumWidth(),dialog.heightForWidth(dialog.minimumWidth()));
    if (dialog.exec()!=QDialog::Accepted) return std::nullopt;
    return name->text();
}
}

MainWindow::MainWindow(
    ApplicationLogger *logger,
    ApplicationLogFile *logFile,
    QWidget *parent,
    MainWindowCoordinator::NetworkFactory networkFactory
) :
    QMainWindow(parent),
    ui(new Ui::MainWindow)
{
    ApplicationAppearance::install();
    ApplicationLanguage::instance();
    const QString overrideConfigPath =
        CommandLineOptions::value(QCoreApplication::arguments(), "--config-path");
    coordinator = new MainWindowCoordinator(this, overrideConfigPath, this, networkFactory);
    savedConnections = coordinator->connectionSettingsService();
    currentConnectionId = savedConnections->currentConnectionId();
    settings = savedConnections->settings();

    upgradeSettings();
    const SavedConnectionStore preferences;
    if (!savedConnections->usesOverrideConfiguration() && !preferences.migrateUpdateCheck(*settings))
        qWarning() << "Could not migrate the startup update preference";

#ifndef Q_OS_MACOS
    // On macOS Qt would replace the Dock icon supplied by the app bundle.
    QApplication::setWindowIcon(QIcon(":/resource/icon.svg"));
#endif
    ui->setupUi(this);
#ifdef Q_OS_MACOS
    PresentationHelpers::blendWindowTitleBar(*this);
    constexpr int lift = 6;
    auto pageMargins = ui->pageLayout->contentsMargins();
    pageMargins.setTop(pageMargins.top()-lift);
    pageMargins.setBottom(pageMargins.bottom()+lift);
    ui->pageLayout->setContentsMargins(pageMargins);
#endif
    ui->centralWidget->setFocus(Qt::OtherFocusReason);
    details = new ConnectionDetailsDialog(coordinator->diagnostics(),coordinator->networkPolicy(),logger,logFile,this);
    connect(ui->detailsButton,&QPushButton::clicked,details,&ConnectionDetailsDialog::openDetails);
    connect(details,&ConnectionDetailsDialog::networkProtectionRequested,ui->inspectNetworkAction,&QAction::trigger);
    connect(ui->openLogAction,&QAction::triggered,details,&ConnectionDetailsDialog::openLogFile);
    authenticationDialogs = coordinator->authenticationDialogs();
    connectionSession = coordinator->connection();
    connectionSession->selectProfile(SavedConnectionService::load(*settings).routingMode);
    systemProxySession = coordinator->systemProxy();
    updateChecker = coordinator->updates();
    connect(coordinator->credentials(),&CredentialAccess::configurationSaved,this,[this](const QString &path) {
        if (settings && settings->fileName()==path) {
            updateConnectionSummary();
            refreshConnectionMenu();
        }
    });
    connect(coordinator->credentials(),&CredentialAccess::temporarySignInStored,this,[this] {
        showNotification(tr("Sign-in kept until you quit"),
            tr("JustConnect could not use a system keyring. Set up a Secret Service keyring to keep future sign-ins after restarting."),
            QSystemTrayIcon::Information);
    },Qt::SingleShotConnection);
    connect(updateChecker, &UpdateChecker::versionInfoChanged, this,
            [this](const VersionInfo &) { updateVersionInfo(); });
    using CheckResult = UpdateChecker::CheckResult;
    using CheckMode = UpdateChecker::CheckMode;
    connect(updateChecker, &UpdateChecker::checkFinished, this,
            [this](CheckResult result,CheckMode mode,const QString &latestVersion) {
                const bool install=result==CheckResult::InstallableUpdate;
                const bool available=install || result==CheckResult::UpdateAvailable;
                if (!available && mode!=CheckMode::Manual) return;
                const bool offer=available || result==CheckResult::ReleaseInfo;
                const auto currentVersion = QApplication::applicationVersion();
                QString title,description,action;
                auto tone = PromptDialog::Tone::Update;
                const bool interrupt=install && connectionSession->isActive();
                const bool reconnect=install && connectionSession->state()==ConnectionState::Running
                    && !savedConnections->usesOverrideConfiguration() && settings->value("Common/ConnectAfterStart").toBool();
                if (offer) {
                    title=available ? tr("Update available") : tr("Latest stable release");
                    description=available ? tr("Version %1 is available. You’re using %2.").arg(latestVersion,currentVersion)
                        : tr("You’re using JustConnect %1. The latest stable release is %2.").arg(currentVersion,latestVersion);
                    if (install) {
                        if (interrupt) description+="\n\n"+tr("Installing will disconnect campus access. Finish any transfers or remote sessions first.");
                        description+="\n\n"+(reconnect
                            ? tr("JustConnect will reopen and try to reconnect because Connect at startup is on.")
                            : tr("JustConnect will reopen disconnected. Your startup settings will stay the same."));
                    } else description+="\n\n"+manualUpdateHint(currentVersion);
                    action=install ? tr("Install update") : tr("Open release page");
                } else if (result==CheckResult::Failed) {
                    title=tr("Could not check for updates");
                    description=tr("JustConnect couldn’t get the latest release information. Try again later.");
                    tone=PromptDialog::Tone::Warning;
                } else {
#ifdef Q_OS_WIN
                    title=QApplication::applicationDisplayName();
#else
                    title=tr("You’re up to date!");
#endif
                    description=currentVersion==latestVersion
                        ? tr("JustConnect %1 is the latest stable release.").arg(currentVersion)
                        : tr("You’re using JustConnect %1. The latest stable release is %2.").arg(currentVersion,latestVersion);
                    // Some system dialogs run a modal loop. Leave the network reply callback first.
                    QTimer::singleShot(0,this,[this,title,description] { showUpdateInformation(title,description); });
                    return;
                }
                // A network reply can finish while aborting. Do not start a nested event loop from its callback.
                auto *prompt=new PromptDialog(this,title,description,tone,action,offer);
                if (install) {
                    prompt->dismissButton()->setText(tr("Later"));
                    if (interrupt) prompt->dismissButton()->setDefault(true);
                }
                if (offer) connect(prompt,&QDialog::accepted,this,[this,install,reconnect,attempt=connectionSession->currentAttempt()] {
                    if (install) installUpdate(reconnect && attempt==connectionSession->currentAttempt());
                    else QDesktopServices::openUrl(QUrl("https://github.com/"+ApplicationConstants::RepositoryName+"/releases/latest"));
                });
                prompt->setAttribute(Qt::WA_DeleteOnClose);
                prompt->setModal(true);
                prompt->show();
            });
    connect(systemProxySession,&SystemProxySession::enabledChanged,this,[this] {
        updateConnectionState(connectionSession->state());
    });
    setupTrayIcon();
    setupConnectionMenu();
    auto *applicationMenu = new QMenu(ui->applicationMenuButton);
    applicationMenu->setToolTipsVisible(true);
    applicationMenu->addAction(ui->checkUpdateAction);
    applicationMenu->addAction(ui->aboutAction);
    ui->applicationMenuButton->setMenu(applicationMenu);
    connect(ui->preferencesButton,&QToolButton::clicked,ui->preferencesAction,&QAction::trigger);
    ui->exitAction->setShortcut(QKeySequence::Quit);
    ui->preferencesAction->setShortcut(QKeySequence::Preferences);
    addAction(ui->exitAction);
    addAction(ui->preferencesAction);
#ifndef Q_OS_MACOS
    ui->menubar->hide();
#endif


    updateConnectionSummary();
    updateVersionInfo();
    updateConnectionState(connectionSession->state());
    trayIcon->show();

    connect(connectionSession, &ConnectionSession::stateChanged, this,
            &MainWindow::updateConnectionState);
    connect(connectionSession, &ConnectionSession::progressChanged, this, [this] { updateConnectionState(connectionSession->state()); });
    connect(connectionSession, &ConnectionSession::observationsChanged, this, &MainWindow::updateMaintenanceDetails);


    // 文件-退出
    connect(ui->exitAction, &QAction::triggered, this, &MainWindow::gracefullyQuit);

    connect(ui->preferencesAction,&QAction::triggered,this,&MainWindow::showApplicationPreferences);

    // 文件-设置
    connect(ui->settingAction,&QAction::triggered,this,[this]{showConnectionSettings();});

    connect(ui->inspectNetworkAction, &QAction::triggered, this, [this] {
        if (!networkPolicyWindow) {
            networkPolicyWindow = new NetworkPolicyWindow(coordinator->networkPolicy(), this);
            networkPolicyWindow->setAttribute(Qt::WA_DeleteOnClose);
        }
        networkPolicyWindow->show();
        networkPolicyWindow->raise();
        networkPolicyWindow->activateWindow();
    });

    connect(ui->clearAuthenticationCacheAction,&QAction::triggered,this,[this] {
        connectionUiController->clearAuthenticationCache();
    });

    connect(ui->clearClientDataAction,&QAction::triggered,this,[this] {
        if (coordinator->credentials()->isBusy(settings->fileName()) || connectionUiController->isConfigurationSaving()) {
            PresentationHelpers::showMessage(this,tr("Secure storage is busy"),tr("Wait for the current operation before clearing legacy data."));return;
        }
        const auto source=coordinator->credentialSource();
        if (!PresentationHelpers::actionPrompt(this,tr("Clear legacy data"),
            tr("Delete old sign-in data for this connection? Current sign-ins and saved credentials will be kept."),tr("Clear"))) return;
        coordinator->credentials()->clearLegacyCache(source).then(this,[this](const CredentialResult &result) {
            if (!result.succeeded()) PresentationHelpers::showMessage(this,tr("Legacy data cleanup incomplete"),PresentationHelpers::credentialOperationMessage(result.status),PromptDialog::Tone::Warning);
            else qInfo().noquote()<<tr("Legacy data cleared for the current connection");
        });
    });

    // 帮助-检查更新
    connect(ui->checkUpdateAction,&QAction::triggered,this,[this] {
        updateChecker->check(CheckMode::Manual);
    });

    // 帮助-项目主页
    connect(ui->projectAction, &QAction::triggered,
            [&]()
            {
                QDesktopServices::openUrl(QUrl(
                    "https://github.com/" + ApplicationConstants::RepositoryName
                ));
            });

    connect(ui->aboutAction, &QAction::triggered, this, [this] { PresentationHelpers::showAboutDialog(this); });

    details->resetLog();
    connectionUiController = new ConnectionUiController(
        this,
        ui->connectButton,
        trayConnectAction,
        connectionSession,
        systemProxySession,
        coordinator->networkPolicy(),
        authenticationDialogs,
        logger,
        coordinator->credentials(),
        [this]() { return savedConnections->settings(); },
        [this]() { return coordinator->credentialSource(); },
        [this](
            const QString &title,
            const QString &content,
            QSystemTrayIcon::MessageIcon icon
        )
        {
            showNotification(title, content, icon);
        },
        this
    );
    connect(connectionUiController,&ConnectionUiController::backgroundFailure,this,[this](const QString &message) {
        // The detailed error dialog is already the fallback on desktops without notifications.
        if (QSystemTrayIcon::isSystemTrayAvailable() && QSystemTrayIcon::supportsMessages())
            showNotification("VPN",message,QSystemTrayIcon::Warning);
    });
    connect(connectionUiController,&ConnectionUiController::configurationRequested,this,[this](ConnectionError reason) {
        showConnectionSettings();
        if (settingWindow) settingWindow->prepareToConnect(reason);
    });
    qApp->installEventFilter(this);
    QApplication::setQuitOnLastWindowClosed(false);
    connect(connectionUiController,&ConnectionUiController::readyToQuit,this,[this] {
        exitReady=true;
        settings->sync();
        if (!property("systemShutdown").toBool() && updateChecker->hasStagedUpdate()
            && !updateChecker->launchStagedUpdate(reconnectAfterUpdate))
            PresentationHelpers::showMessage(this,tr("Could not start the installer"),
                tr("JustConnect will close. Reopen it to try the update again."),PromptDialog::Tone::Warning);
        emit shutdownSettled(true);
        QMetaObject::invokeMethod(qApp, &QCoreApplication::quit, Qt::QueuedConnection);
    });
    connect(connectionUiController,&ConnectionUiController::quitFailed,this,[this](const QString &code) {
        emit shutdownSettled(false);
        qWarning() << code << "core_active" << connectionSession->isActive()
            << "proxy_busy" << systemProxySession->isBusy() << "proxy_unrestored" << systemProxySession->needsCleanup()
            << "credential_work" << coordinator->credentials()->isBusy();
        if (property("systemShutdown").toBool()) return;
        PresentationHelpers::activateWindow(this);
        auto *message=new PresentationHelpers::PromptDialog(this,tr("Exit incomplete"),
            tr("Cleanup failed or timed out. New connections and reconnection are stopped. Check network recovery and retry Exit. The application remains available while the core or storage work is still running."),
            PresentationHelpers::PromptDialog::Tone::Warning,tr("Retry"),true);
        message->setAttribute(Qt::WA_DeleteOnClose);
        connect(message,&QDialog::accepted,this,&MainWindow::gracefullyQuit);
        message->open();
    });

    viewsInitialized=true;
    const auto arguments=qApp->arguments();
    const auto startup=arguments.value(1);
    const bool updateFailed=startup==UpdateInstaller::FailedOption;
    const bool afterUpdate=updateFailed || UpdateInstaller::isRestartOption(startup);
    const bool connectAtStartup=settings->value("Common/ConnectAfterStart").toBool();
    if (afterUpdate ? startup==UpdateInstaller::ResumeOption && connectAtStartup
                    : connectAtStartup || arguments.contains("--connect"))
        connectionUiController->enableCampusAccess();

    if (updateFailed) QTimer::singleShot(0,this,[this,reason=arguments.value(2)] {
        const bool cancelled=reason==UpdateInstaller::AuthorizationCancelled;
        QString message;
        if (cancelled) message=tr("System authorization was cancelled. The update was not installed.");
        else if (reason==UpdateInstaller::AuthorizationFailed)
            message=tr("The installer could not get system authorization. Check your permissions before trying again.");
        else if (reason==UpdateInstaller::ReleaseUnavailable)
            message=tr("JustConnect could not confirm the release on GitHub after closing. Check your internet connection and try again later.");
        else if (reason==UpdateInstaller::VerificationFailed)
            message=tr("JustConnect could not verify the downloaded installer. Check for updates to download a new copy.");
        else message=tr("The update could not be installed. Check available disk space and installation permissions.");
        message+="\n\n"+tr("Running version %1").arg(QCoreApplication::applicationVersion());
        auto *prompt=new PromptDialog(this,cancelled ? tr("Update cancelled") : tr("Update incomplete"),message,
            cancelled ? PromptDialog::Tone::Information : PromptDialog::Tone::Warning,tr("Check for updates"),true);
        prompt->dismissButton()->setText(tr("Later"));
        prompt->setAttribute(Qt::WA_DeleteOnClose);
        connect(prompt,&QDialog::accepted,ui->checkUpdateAction,&QAction::trigger);
        prompt->open();
    });
    else if (!afterUpdate && preferences.checkUpdatesAtStartup())
    {
        updateChecker->check();
    }

    if (afterUpdate || !savedConnections->silentStartEnabled() || !QSystemTrayIcon::isSystemTrayAvailable())
    {
        show();

    }
}

void MainWindow::showUpdateInformation(const QString &title,const QString &description)
{
#if defined(Q_OS_MACOS) || defined(Q_OS_WIN)
    if (showNativeUpdateInformation(title,description)) return;
#endif
    auto *dialog = new QMessageBox(QMessageBox::Information,title,description,QMessageBox::Ok,this);
    dialog->setTextFormat(Qt::PlainText);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setModal(true);
    dialog->show();
}

void MainWindow::installUpdate(bool reconnect)
{
    if (!updateChecker->canInstall()) return;
    auto *progress=new PresentationHelpers::UpdateProgressDialog(this);
    progress->setAttribute(Qt::WA_DeleteOnClose);
    progress->setModal(true);
    connect(progress,&QDialog::rejected,updateChecker,&UpdateChecker::cancelDownload);
    connect(updateChecker,&UpdateChecker::updateProgress,progress,[progress](qint64 received,qint64 total) {
        progress->setDownloadProgress(int(received*100/total));
    });
    connect(updateChecker,&UpdateChecker::updateDownloaded,progress,[this,progress,reconnect,attempt=connectionSession->currentAttempt()] {
        reconnectAfterUpdate=reconnect && attempt==connectionSession->currentAttempt()
            && connectionSession->state()==ConnectionState::Running;
        progress->prepareToInstall();
        connect(connectionUiController,&ConnectionUiController::quitFailed,progress,&QDialog::accept);
        gracefullyQuit();
    });
    connect(updateChecker,&UpdateChecker::updateDownloadFailed,progress,[this,progress] {
        progress->accept();
        PresentationHelpers::showMessage(this,tr("Update download failed"),
            tr("The download could not be completed or verified. Check for updates to try again."),PromptDialog::Tone::Warning);
    });
    progress->show();
    updateChecker->download();
}

void MainWindow::changeEvent(QEvent *event)
{
    QMainWindow::changeEvent(event);
    if (event->type()!=QEvent::LanguageChange || !viewsInitialized) return;
    ui->retranslateUi(this);
    copyClashScriptAction->setText(tr("Copy Clash script"));
    removeClashScriptAction->setText(tr("Remove JustConnect rules…"));
    addConnectionAction->setText(tr("Add connection…"));renameConnectionAction->setText(tr("Rename connection…"));deleteConnectionAction->setText(tr("Delete connection…"));
    trayConnectionMenu->setTitle(tr("Connections"));trayShowAction->setText(tr("Show window"));
    trayCloseAction->setText(tr("Exit %1").arg(QApplication::applicationName()));
    connectionUiController->refreshActions();refreshConnectionMenu();updateConnectionSummary();updateVersionInfo();updateConnectionState(connectionSession->state());
}

bool MainWindow::eventFilter(QObject *watched,QEvent *event)
{
    if (watched==qApp && event->type()==QEvent::Quit && !exitReady) {
        event->ignore();
        gracefullyQuit();
        return true;
    }
    return QMainWindow::eventFilter(watched,event);
}

void MainWindow::closeEvent(QCloseEvent *event)
{
    if (exitReady) { event->accept();return; }
    event->ignore();
    if (SavedConnectionStore().closeToTray() && trayIcon && trayIcon->isVisible()
        && QSystemTrayIcon::isSystemTrayAvailable()) {
        hide();
    } else {
        gracefullyQuit();
    }
}


void MainWindow::showApplicationPreferences()
{
    if (!preferencesWindow) preferencesWindow=new ApplicationPreferencesDialog(this);
    PresentationHelpers::activateWindow(preferencesWindow);
}

void MainWindow::showConnectionSettings() {
    if (connectionUiController->isConfigurationSaving()) {
        PresentationHelpers::showMessage(this,tr("Saving connection"),tr("Wait for the save to finish."));return;
    }
    if (!settingWindow) {
        if (!connectionSession->isActive()) connectionUiController->cancelPendingCredentials();
        settingWindow=new SettingWindow(this,coordinator->credentials(),coordinator->credentialSource());
        settingWindow->setObjectName("connectionSettingsDialog");
        const auto path=settings->fileName();
        connect(settingWindow,&QDialog::accepted,this,[this,path] {
            if (settings->fileName()==path)
                connectionSession->selectProfile(SavedConnectionService::load(*settings).routingMode);
        });
        connect(settingWindow,&SettingWindow::connectRequested,this,[this,path] {
            if (settings->fileName()==path) connectionUiController->enableCampusAccess();
        },Qt::QueuedConnection);
    }
    settingWindow->setProfileEditable(!connectionSession->isActive());
    PresentationHelpers::activateWindow(settingWindow);
}

void MainWindow::resetConnectionUi()
{
    connectionUiController->cancelPendingCredentials();
    connectionSession->selectProfile(SavedConnectionService::load(*settings).routingMode);
    updateConnectionSummary();
    details->resetLog();
}

void MainWindow::updateConnectionState(ConnectionState state)
{
    if (settingWindow) settingWindow->setProfileEditable(!connectionSession->isActive());
    const auto phase = connectionSession->phase();
    const bool recoveryFailed = connectionSession->networkRecoveryFailed();
    const bool localProxyReady = connectionSession->localProxyReady();
    const bool localMode = connectionSession->usesLocalProxy();
    ui->inspectNetworkAction->setEnabled(!localMode);
    if (localMode && networkPolicyWindow) networkPolicyWindow->close();
    QString title;
    QString detail;

    switch (state)
    {
    case ConnectionState::Disconnected:
        title = tr("Not connected");
        detail = tr("Connect to access campus resources.");
        break;
    case ConnectionState::Starting:
        switch (phase) {
        case ConnectionPhase::Initializing: title=tr("Initializing");break;
        case ConnectionPhase::Starting: title=tr("Starting session");break;
        case ConnectionPhase::Restoring: title=tr("Restoring authentication");break;
        case ConnectionPhase::Authenticating: title=tr("Waiting for sign-in");break;
        case ConnectionPhase::AuthenticationSucceeded: title=tr("Establishing tunnel");break;
        case ConnectionPhase::ReauthenticationRequired: title=tr("Sign in again");break;
        case ConnectionPhase::TransportReady: title=tr("Tunnel ready");break;
        case ConnectionPhase::NetworkRecovering: title=tr("Checking network recovery");break;
        case ConnectionPhase::NetworkPreparing: title=tr("Preparing campus access");break;
        case ConnectionPhase::NetworkRestoring: title=tr("Restoring network");break;
        case ConnectionPhase::CampusReady: title=tr("Campus access ready");break;
        }
        detail = tr("Campus access is not ready yet.");
        break;
    case ConnectionState::Running:
        if (localProxyReady) {
            title = tr("Local proxy ready");
            detail = tr("Only apps configured to use the proxy send traffic through it. System routing and DNS are unchanged.");
            break;
        }
        title = phase == ConnectionPhase::CampusReady ? tr("Connected")
            : phase == ConnectionPhase::NetworkRestoring ? tr("Restoring network") : tr("Tunnel ready");
        detail = phase == ConnectionPhase::CampusReady ? tr("Campus IPv4 access is ready.")
            : phase == ConnectionPhase::NetworkRestoring ? tr("Campus access is paused until network recovery is confirmed.")
            : systemProxySession->needsCleanup() && !systemProxySession->isEnabled()
            ? tr("System proxy state is unconfirmed. Check remaining settings.")
            : systemProxySession->isEnabled()
            ? tr("Tunnel and system proxy are available; campus access is not ready yet.")
            : tr("Tunnel and local proxy are available; campus access is not ready yet.");
        break;
    case ConnectionState::Stopping:
        title = recoveryFailed ? tr("Recovery incomplete") : tr("Disconnecting");
        detail = recoveryFailed ? tr("Select Retry recovery to finish restoring your network.") : tr("Safely closing this connection.");
        break;
    case ConnectionState::Reconnecting:
        title = tr("Reconnecting");
        detail = tr("Reconnect %1/%2 is waiting for its next attempt.").arg(connectionSession->reconnectAttempt()).arg(ConnectionSessionState::MaxReconnectAttempts);
        break;
    case ConnectionState::Interrupted:
        title = tr("Connection interrupted");
        detail = tr("The core stopped unexpectedly. See Details for the log.");
        break;
    case ConnectionState::Failed:
        if (!connectionSession->dnsConflictSource().isEmpty()) {
            title=tr("Automatic routing stopped");
            detail=tr("Signed in, then stopped due to a DNS conflict. Network recovery is complete.");
        } else if (phase==ConnectionPhase::ReauthenticationRequired) {
            title=tr("Sign in again");
            detail=tr("Select Connect to start a new session.");
        } else if (connectionSession->signInRejected()) {
            title=tr("Sign-in failed");
            detail=tr("Check the sign-in method and try again.");
        } else if (connectionSession->signInUnconfirmed()) {
            title=tr("Sign-in incomplete");
            detail=tr("See Details for the last sign-in step.");
        } else if (phase==ConnectionPhase::NetworkRestoring) {
            title=tr("Disconnected");
            detail=tr("Network recovery is confirmed. See Details for the earlier error.");
        } else {
            title = tr("Connection failed");
            detail = tr("Check your network and account settings. See Details for the log.");
        }
        break;
    }

    statusTitle = title;
    statusDetail = detail;
    const bool needsAttention=state==ConnectionState::Failed || state==ConnectionState::Interrupted || recoveryFailed;
    if (!localProxyReady) { clashHint=nullptr; clashHintTimer.stop(); details->setClashDestinations({}); }
    ui->statusHintLabel->setText(localProxyReady ? (clashHint ? tr(clashHint) : tr("Copy proxy URLs from Details."))
                                                : needsAttention ? detail : QString());
    ui->statusHintLabel->setVisible(needsAttention || localProxyReady);
    ui->statusTitleLabel->setText(title);
    static const QIcon idleArtwork(":/resource/icon.svg");
    static const QIcon busyArtwork(":/resource/refresh.svg");
    static const QIcon warningArtwork(":/resource/prompt-warning.svg");
    static const QIcon connectedArtwork(":/resource/connection-ready.svg");
    const bool connected = state == ConnectionState::Running && (phase == ConnectionPhase::CampusReady || localProxyReady);
    const auto &artwork=needsAttention ? warningArtwork : connected ? connectedArtwork
        : state==ConnectionState::Disconnected ? idleArtwork : busyArtwork;
    ui->statusIndicator->setArtwork(artwork,needsAttention);
    if (trayIcon) {
#ifdef Q_OS_MACOS
        static const QIcon idleTrayArtwork = [] {
            QIcon icon(":/resource/tray-link.svg");icon.setIsMask(true);return icon;
        }();
        static const QIcon connectedTrayArtwork = [] {
            QIcon icon(":/resource/tray-link-ready.svg");icon.setIsMask(true);return icon;
        }();
        const auto &trayArtwork = connected ? connectedTrayArtwork : idleTrayArtwork;
#else
        const auto trayArtwork = connected ? connectedArtwork : QApplication::windowIcon();
#endif
        if (trayIcon->icon().cacheKey() != trayArtwork.cacheKey())
            trayIcon->setIcon(trayArtwork);
    }
    updateMaintenanceDetails();

    const bool primary = state == ConnectionState::Disconnected || state == ConnectionState::Failed
        || state == ConnectionState::Interrupted || (state == ConnectionState::Stopping && recoveryFailed);
    auto *button = ui->connectButton;
    const auto oldPrimary = button->property("primaryAction");
    if (!oldPrimary.isValid() || oldPrimary.toBool() != primary) {
        button->setProperty("primaryAction",primary);
        button->style()->unpolish(button);
        button->style()->polish(button);
        button->update();
    }
}

void MainWindow::updateMaintenanceDetails()
{
    static const QHash<QString, const char *> results{
        {"running", QT_TR_NOOP("In progress")}, {"succeeded", QT_TR_NOOP("Succeeded")},
        {"failed", QT_TR_NOOP("Failed")}, {"required", QT_TR_NOOP("Sign in again")},
        {"disabled", QT_TR_NOOP("Disabled")}, {"unavailable", QT_TR_NOOP("Unavailable")},
    };
    auto detail = statusDetail;
    const auto mode = connectionSession->keepAliveOptions().mode;
    const QPair<QString, QString> maintenance[]{{"renewal",tr("Session renewal")},
        {"traffic",mode=="target" ? tr("Traffic keepalive (HTTP GET)") : mode=="off" ? tr("Traffic keepalive") : tr("Traffic keepalive (campus DNS)")},
        {"nodes",tr("Node maintenance")},{"tunnel",tr("Tunnel maintenance")}};
    bool trafficUnavailable = false;
    for (const auto &[stage,label]:maintenance) {
        const auto observed=connectionSession->observation(stage);
        if (observed.result.isEmpty()) continue;
        detail += tr("\nLast %1: %2").arg(label, tr(results.value(observed.result, QT_TR_NOOP("Unknown"))));
        if (observed.observedAt.isValid()) detail += " · "+observed.observedAt.toLocalTime().toString(Qt::ISODate);
        if (stage=="traffic") trafficUnavailable = observed.result=="unavailable";
    }
    if (trafficUnavailable) detail += tr("\nNo authorized probe resource or campus DNS is available. Check the target and gateway authorization.");
    if (trayIcon) trayIcon->setToolTip(QApplication::applicationName()+" · "+statusTitle+"\n"+detail);
    details->setConnectionStatus(detail);
}

QString MainWindow::connectionName() const
{
    if (savedConnections->usesOverrideConfiguration())
        return QFileInfo(settings->fileName()).completeBaseName();
    return currentConnectionId.isEmpty() ? defaultConnectionLabel(*settings) : currentConnectionId;
}

void MainWindow::updateConnectionSummary()
{
    const auto name = connectionName();
    const auto server = settings->value("JustConnect/ServerAddress").toString().trimmed();
    ui->profileMenuButton->setText(name);
    ui->profileMenuButton->setAccessibleName(tr("Current connection: %1").arg(name));
    ui->profileMenuButton->setToolTip(server.isEmpty() || server == name ? name : name + "\n" + server);
    details->setConnectionSummary(QStringLiteral("aTrust · ") + name + (server.isEmpty()
        ? QStringLiteral(" · ") + tr("No server configured")
        : server == name ? QString() : QStringLiteral(" · ") + server));
}

void MainWindow::restoreWindow()
{
    if (exitReady || property("systemShutdown").toBool()) return;
    PresentationHelpers::activateWindow(this);
    if (auto *dialog = QApplication::activeModalWidget()) PresentationHelpers::activateWindow(dialog);
}

void MainWindow::setupTrayIcon()
{
    // 系统托盘
    trayIcon = new QSystemTrayIcon(this);
    trayIcon->setToolTip(QApplication::applicationName());

    trayConnectAction = new QAction(tr("Connect"), this);
    trayConnectionMenu = new QMenu(tr("Connections"), this);
    trayShowAction = new QAction(tr("Show window"), this);trayShowAction->setObjectName("trayShowAction");
    trayCloseAction = new QAction(tr("Exit %1").arg(QApplication::applicationName()), this);
    auto *trayMenu = new QMenu(this);
    trayMenu->addAction(trayConnectAction);
    trayMenu->addSeparator();
    trayMenu->addMenu(trayConnectionMenu);
    trayMenu->addSeparator();
    trayMenu->addAction(trayShowAction);
    trayMenu->addAction(trayCloseAction);
    connect(trayShowAction, &QAction::triggered, this, &MainWindow::restoreWindow);
    connect(trayCloseAction, &QAction::triggered, this, &MainWindow::gracefullyQuit);
    trayIcon->setContextMenu(trayMenu);
#ifndef Q_OS_MACOS
    connect(trayIcon, &QSystemTrayIcon::activated, this, [this](QSystemTrayIcon::ActivationReason reason) {
        if (reason != QSystemTrayIcon::Context) restoreWindow();
    });
#else
    // Cocoa reports Dock reopen as activation. Leave the initial silent launch alone.
    QTimer::singleShot(0, this, [this] {
        connect(qApp, &QGuiApplication::applicationStateChanged, this, [this](Qt::ApplicationState state) {
            if (state == Qt::ApplicationActive && isHidden() && !QApplication::activePopupWidget()
                && !QApplication::activeModalWidget()) restoreWindow();
        });
    });
#endif
}

void MainWindow::setupConnectionMenu()
{
    // Cocoa uses separate menu surfaces. Share their actions instead of sharing submenus.
    auto *popup = new QMenu(ui->profileMenuButton);
    ui->profileMenuButton->setMenu(popup);
    switchGroup = new QActionGroup(ui->profileMenu);
    traySwitchGroup = new QActionGroup(trayConnectionMenu);
    switchGroup->setExclusive(true);
    traySwitchGroup->setExclusive(true);
    connectionActionsSeparator = ui->profileMenu->addSeparator();
    ui->profileMenu->addAction(ui->settingAction);
    addConnectionAction = ui->profileMenu->addAction(tr("Add connection…"));
    renameConnectionAction = ui->profileMenu->addAction(tr("Rename connection…"));
    renameConnectionAction->setObjectName("renameConnectionAction");
    deleteConnectionAction = ui->profileMenu->addAction(tr("Delete connection…"));
    deleteConnectionAction->setObjectName("deleteConnectionAction");
    ui->profileMenu->addSeparator();
    copyClashScriptAction = ui->profileMenu->addAction(tr("Copy Clash script"),this,[this]{ exportClashScript(true); });
    copyClashScriptAction->setObjectName("copyClashScriptAction");
    importClashScriptAction = ui->profileMenu->addAction(QString(),this,[this]{ exportClashScript(false); });
    importClashScriptAction->setObjectName("importClashScriptAction");
    removeClashScriptAction=ui->profileMenu->addAction(tr("Remove JustConnect rules…"),this,[this] {
        changeClashScript(ClashExtension::vergeGlobalScriptPath(),std::nullopt);
    });
    removeClashScriptAction->setObjectName("removeClashScriptAction");
    removeClashScriptAction->setVisible(false);
    clashHintTimer.setSingleShot(true);
    connect(&clashHintTimer,&QTimer::timeout,this,[this] {
        clashHint=nullptr;
        updateConnectionState(connectionSession->state());
    });
    for (auto *menu:{popup,ui->profileMenu}) connect(menu,&QMenu::aboutToShow,this,[this] {
        removeClashScriptAction->setVisible(ClashExtension::hasIntegration(ClashExtension::vergeGlobalScriptPath()));
        updateClashExport();
    });
    connect(connectionSession,&ConnectionSession::stateChanged,this,&MainWindow::updateClashExport);
    connect(coordinator->networkPolicy(),&NetworkPolicySession::changed,this,&MainWindow::updateClashExport);
    ui->profileMenu->addSeparator();
    ui->profileMenu->addAction(ui->clearAuthenticationCacheAction);
    ui->profileMenu->addAction(ui->clearClientDataAction);
    popup->addActions(ui->profileMenu->actions());

    connect(addConnectionAction, &QAction::triggered, this, &MainWindow::createConnection);
    addConnectionAction->setObjectName("addConnectionAction");
    connect(renameConnectionAction, &QAction::triggered, this, &MainWindow::renameCurrentConnection);
    connect(deleteConnectionAction, &QAction::triggered, this, &MainWindow::deleteCurrentConnection);

    refreshConnectionMenu();
}

void MainWindow::refreshConnectionMenu()
{
    auto connectionIds = savedConnections->connections();
    connectionIds.prepend(QString());
    const auto actions = switchGroup->actions();
    const bool rebuild = actions.size() != connectionIds.size()
        || !std::equal(actions.cbegin(), actions.cend(), connectionIds.cbegin(),
            [](const QAction *action, const QString &id) { return action->data().toString() == id; });
    const bool overrideConfiguration = savedConnections->usesOverrideConfiguration();
    const auto defaultName = currentConnectionId.isEmpty() && !overrideConfiguration
        ? connectionName()
        : defaultConnectionLabel(QSettings(SavedConnectionStore().connectionPath({}), QSettings::IniFormat));
    const auto updateMenu = [&](QMenu *menu, QActionGroup *group, QAction *before = nullptr) {
        if (rebuild) {
            qDeleteAll(group->actions());
            for (const auto &id : connectionIds) {
                auto *action = new QAction(id, menu);
                menu->insertAction(before, action);
                action->setData(id);
                action->setCheckable(true);
                group->addAction(action);
                connect(action, &QAction::triggered, this, [this, id] { switchConnection(id); });
            }
        }
        for (auto *action : group->actions()) {
            const auto id = action->data().toString();
            if (id.isEmpty()) action->setText(defaultName);
            action->setChecked(id == currentConnectionId && (id.isEmpty() || !overrideConfiguration));
        }
    };
    updateMenu(ui->profileMenu, switchGroup, connectionActionsSeparator);
    updateMenu(trayConnectionMenu, traySwitchGroup);
    if (rebuild) ui->profileMenuButton->menu()->insertActions(connectionActionsSeparator, switchGroup->actions());

    updateClashExport();
    const bool currentProfileIsManaged = !currentConnectionId.isEmpty() && !overrideConfiguration;
    renameConnectionAction->setEnabled(currentProfileIsManaged);
    deleteConnectionAction->setEnabled(currentProfileIsManaged);
}

void MainWindow::updateClashExport()
{
    const bool local=connectionSession->localProxyReady();
    const bool ready=local && !clashImportRunning && coordinator->networkPolicy()->canReadLocalProxyResources();
    for (auto *action:{copyClashScriptAction,importClashScriptAction}) {
        action->setVisible(local);
        action->setEnabled(ready);
    }
    removeClashScriptAction->setEnabled(!clashImportRunning && (!local || ready));
    if (local) importClashScriptAction->setText(ClashExtension::vergeGlobalScriptPath().isEmpty()
        ? tr("Set up Clash Verge Rev…") : tr("Import into Clash Verge Rev…"));
}

void MainWindow::showClashFeedback(const char *message)
{
    if (!connectionSession->localProxyReady()) return;
    clashHint=message;
    clashHintTimer.start(10000);
    const auto text=tr(message);
    ui->statusHintLabel->setText(text);
    QAccessibleAnnouncementEvent announcement(ui->statusHintLabel,text);
    QAccessible::updateAccessibility(&announcement);
    if (!isVisible()) showNotification(tr("Clash script"),text);
}

void MainWindow::exportClashScript(bool copy)
{
    auto *policy=coordinator->networkPolicy();
    if (clashImportRunning || !connectionSession->localProxyReady() || !policy->canReadLocalProxyResources()) return;
    const auto path=copy ? QString{} : ClashExtension::vergeGlobalScriptPath();
    if (!copy && path.isEmpty()) {
        updateClashExport();
        return PresentationHelpers::showMessage(this,tr("Set up Clash Verge Rev"),
            tr("No global script was found. Open Clash Verge Rev and set up a profile, or choose Copy Clash script for manual setup."));
    }
    details->setClashDestinations({});
    showClashFeedback(QT_TR_NOOP("Reading campus rules…"));
    policy->readLocalProxyResources([this,copy,path](const QJsonObject &resources) {
        if (!connectionSession->localProxyReady()) return;
        if (resources.isEmpty())
            return showClashFeedback(QT_TR_NOOP("Could not read campus rules. Try again from the connection menu."));
        const auto prepared=ClashExtension::prepare(connectionSession->localProxyExportOptions(),connectionName(),resources);
        details->setClashDestinations(prepared.destinations);
        if (prepared.extension.isEmpty()) return showClashFeedback(prepared.skipped
            ? QT_TR_NOOP("No eligible rules. See Details for skipped destinations.")
            : QT_TR_NOOP("No eligible campus rules to export."));
        if (copy) {
            const auto script=prepared.script();
            auto *clipboard=QApplication::clipboard();
            clipboard->setText(script);
            if (clipboard->text()!=script) return showClashFeedback(QT_TR_NOOP("Could not copy the script. Check clipboard access and try again."));
            return showClashFeedback(prepared.skipped ? QT_TR_NOOP("Clash script copied. See Details for skipped destinations.")
                : QT_TR_NOOP("Clash script copied."));
        }
        changeClashScript(path,prepared);
    });
}

void MainWindow::changeClashScript(const QString &path, const std::optional<ClashExtension::Export> &prepared)
{
    if (clashImportRunning) return;
    const auto attempt=connectionSession->currentAttempt();
    clashImportRunning=true;
    updateClashExport();
    clashHintTimer.stop();
    clashHint=nullptr;
    updateConnectionState(connectionSession->state());
    const bool accepted=prepared
        ? PresentationHelpers::actionPrompt(this,tr("Update all Clash Verge Rev profiles?"),
            tr("The global script will use campus rules from %1 (%2 total). They replace previous JustConnect rules and take priority over existing rules. Your own script is kept and runs first.")
                .arg(connectionName(),QString::number(prepared->ruleCount))
                + (prepared->skipped ? tr("\n\n%1 skipped. See Details for the reasons.").arg(prepared->skipped) : QString()),
            tr("Import"))
        : PresentationHelpers::actionPrompt(this,tr("Remove JustConnect rules?"),
            tr("This removes the JustConnect proxy and rules from the global script for all Clash Verge Rev profiles. Your own script and backups are kept."),tr("Remove"));
    if (!accepted || (prepared && (attempt!=connectionSession->currentAttempt() || !connectionSession->localProxyReady()))) {
        clashImportRunning=false;
        updateClashExport();
        return;
    }
    if (prepared) showClashFeedback(QT_TR_NOOP("Saving the Clash Verge Rev global script…"));
    QtConcurrent::run([path,prepared] {
        return prepared ? ClashExtension::importScript(path,*prepared) : ClashExtension::removeScript(path);
    }).then(this,[this,attempt,remove=!prepared,skipped=prepared && prepared->skipped](ClashExtension::ImportResult result) {
        clashImportRunning=false;
        removeClashScriptAction->setVisible(ClashExtension::hasIntegration(ClashExtension::vergeGlobalScriptPath()));
        updateClashExport();
        if (!remove && (attempt!=connectionSession->currentAttempt() || !connectionSession->localProxyReady())) return;
        using Result=ClashExtension::ImportResult;
        if (result==Result::Saved) {
            if (remove) {
                details->setClashDestinations({});
                return PresentationHelpers::showMessage(this,tr("JustConnect rules removed"),
                    tr("Reactivate profiles in Clash Verge Rev to apply the change."));
            }
            return showClashFeedback(skipped ? QT_TR_NOOP("Script imported. Reactivate profiles in Clash Verge Rev. See Details for skipped destinations.")
                : QT_TR_NOOP("Script imported. Reactivate profiles in Clash Verge Rev to apply it."));
        }
        clashHintTimer.stop();
        clashHint=nullptr;
        updateConnectionState(connectionSession->state());
        PresentationHelpers::showMessage(this,tr("Could not update the Clash script"),
            result==Result::Conflict
                ? tr("The script changed or the JustConnect section could not be verified. Your file was left untouched. Review it in Clash Verge Rev.")
                : tr("Could not save the global script or its backup. Check that the file exists and is writable."),PromptDialog::Tone::Warning);
    });
}

bool MainWindow::switchConnection(const QString &connectionId)
{
    if (!savedConnections->usesOverrideConfiguration()
        && connectionId == currentConnectionId)
    {
        return true;
    }

    if (connectionSession != nullptr && connectionSession->isActive())
    {
        PresentationHelpers::showMessage(this, tr("Could not switch connection"), tr("Disconnect before switching connections."),PromptDialog::Tone::Warning);
        refreshConnectionMenu();
        return false;
    }

    if (connectionUiController->isConfigurationSaving() || (settingWindow && settingWindow->isSaving())) {
        PresentationHelpers::showMessage(this,tr("Saving connection"),tr("Wait for the save before switching connections."));refreshConnectionMenu();return false;
    }
    if (settingWindow != nullptr)
    {
        settingWindow->close();
    }

    if (!savedConnections->switchTo(connectionId))
    {
        PresentationHelpers::showMessage(this,tr("Could not switch connection"),tr("Could not save the current connection or read the selected connection. Check the file permissions and contents."),PromptDialog::Tone::Warning);
        refreshConnectionMenu();
        return false;
    }
    settings = savedConnections->settings();
    currentConnectionId = savedConnections->currentConnectionId();

    upgradeSettings();
    resetConnectionUi();
    refreshConnectionMenu();

    qInfo().noquote() << tr("Switched connection");
    return true;
}

void MainWindow::createConnection()
{
    if (connectionUiController->isConfigurationSaving() || (settingWindow && settingWindow->isSaving())) {
        PresentationHelpers::showMessage(this,tr("Saving connection"),tr("Wait for the save before adding a connection."));return;
    }
    if (connectionSession != nullptr && connectionSession->isActive())
    {
        PresentationHelpers::showMessage(this, tr("Could not add connection"), tr("Disconnect before adding a connection."),PromptDialog::Tone::Warning);
        return;
    }

    const auto current=SavedConnectionService::load(*settings);
    bool reuseServer=false;
    const auto name=requestConnectionName(this,tr("Add connection…"),tr("Continue"),{},
        current.endpoint.server.isEmpty() || current.endpoint.authType.isEmpty() ? nullptr : &reuseServer);
    if (!name)
    {
        return;
    }

    const auto draft=std::make_shared<QTemporaryDir>();
    if (!draft->isValid())
    {
        PresentationHelpers::showMessage(this, tr("Could not add connection"), tr("The new connection could not be created."),PromptDialog::Tone::Critical);
        return;
    }
    QSettings draftSettings(draft->filePath("connection.ini"),QSettings::IniFormat);
    DefaultSettings::reset(draftSettings);
    if (reuseServer) {
        auto values=DefaultSettings::schoolTemplate(*settings);
        // A local draft can retain the selected gateway method, unlike an exported template.
        for (const auto *key : {"JustConnect/AuthID","JustConnect/AuthSubType","JustConnect/LoginDomain",DefaultSettings::SignInMethodName})
            values.insert(key,settings->value(key).toString());
        for (auto it=values.cbegin();it!=values.cend();++it) draftSettings.setValue(it.key(),it.value());
    }
    const auto source=CredentialAccess::source(draftSettings,{});
    if (source.scope.isEmpty()) {
        PresentationHelpers::showMessage(this,tr("Could not add connection"),tr("The new connection could not be created."),PromptDialog::Tone::Critical);
        return;
    }
    if (settingWindow) settingWindow->close();
    connectionUiController->cancelPendingCredentials();
    settingWindow=new SettingWindow(this,coordinator->credentials(),source,nullptr,[this,draft,requestedName=*name] {
        if (connectionSession->isActive()
            || savedConnections->createAndSwitch(requestedName,draft->filePath("connection.ini")).isEmpty()) return false;
        settings=savedConnections->settings();
        currentConnectionId=savedConnections->currentConnectionId();
        resetConnectionUi();
        refreshConnectionMenu();
        return true;
    });
    settingWindow->setObjectName("connectionSettingsDialog");
    connect(settingWindow,&SettingWindow::connectRequested,connectionUiController,&ConnectionUiController::enableCampusAccess,Qt::QueuedConnection);
    PresentationHelpers::activateWindow(settingWindow);
}

void MainWindow::renameCurrentConnection()
{
    if (coordinator->credentials()->isBusy(settings->fileName()) || connectionUiController->isConfigurationSaving() || (settingWindow && settingWindow->isSaving())) {
        PresentationHelpers::showMessage(this,tr("Secure storage is busy"),tr("Wait for the current operation before renaming."));return;
    }
    const auto name=requestConnectionName(this,tr("Rename connection…"),tr("Rename"),currentConnectionId);
    if (!name)
    {
        return;
    }

    const QString normalizedName = savedConnections->normalizeConnectionId(*name);
    if (normalizedName.isEmpty())
    {
        PresentationHelpers::showMessage(this, tr("Could not rename connection"), tr("The connection name cannot be empty."),PromptDialog::Tone::Warning);
        return;
    }
    if (normalizedName == currentConnectionId)
    {
        return;
    }
    if (connectionSession != nullptr && connectionSession->isActive())
    {
        PresentationHelpers::showMessage(this, tr("Could not rename connection"), tr("Disconnect before renaming a connection."),PromptDialog::Tone::Warning);
        return;
    }

    if (settingWindow != nullptr)
    {
        settingWindow->close();
    }
    connectionUiController->cancelPendingCredentials();
    const auto source=coordinator->credentialSource();
    coordinator->credentials()->migrate(source).then(this,[this,source,normalizedName](const CredentialResult &result) {
        if (!CredentialAccess::matches(source,*settings)) return;
        if (!result.succeeded()) {PresentationHelpers::showMessage(this,tr("Rename incomplete"),PresentationHelpers::credentialOperationMessage(result.status)+tr("\nComplete the legacy credential migration first, or add a new connection."),PromptDialog::Tone::Warning);return;}
        if (!savedConnections->renameCurrent(normalizedName)) {PresentationHelpers::showMessage(this,tr("Could not rename connection"),tr("The name is already in use or the connection cannot be renamed."),PromptDialog::Tone::Warning);return;}
        currentConnectionId=savedConnections->currentConnectionId();settings=savedConnections->settings();
        updateConnectionSummary();refreshConnectionMenu();details->resetLog();qInfo().noquote()<<tr("Connection renamed");
    });
}

void MainWindow::deleteCurrentConnection()
{
    if (savedConnections->usesOverrideConfiguration()) {PresentationHelpers::showMessage(this,tr("Could not delete connection"),tr("External connections cannot be deleted here."),PromptDialog::Tone::Warning);return;}
    if (coordinator->credentials()->isBusy(settings->fileName()) || connectionUiController->isConfigurationSaving() || (settingWindow && settingWindow->isSaving())) {
        PresentationHelpers::showMessage(this,tr("Secure storage is busy"),tr("Wait for the current operation before deleting the connection."));return;
    }
    if (currentConnectionId.isEmpty())
    {
        PresentationHelpers::showMessage(this, tr("Could not delete connection"), tr("The primary connection cannot be deleted."),PromptDialog::Tone::Warning);
        return;
    }

    if (!PresentationHelpers::actionPrompt(this,tr("Delete connection"),
        tr("Delete “%1”?").arg(currentConnectionId) + "\n\n" +
        tr("This removes its settings and old cache. Clear saved credentials and sign-ins first if you want them removed too."),
        tr("Delete"))) return;

    if (connectionSession != nullptr && connectionSession->isActive())
    {
        PresentationHelpers::showMessage(this, tr("Could not delete connection"), tr("Disconnect before deleting a connection."),PromptDialog::Tone::Warning);
        return;
    }
    if (settingWindow != nullptr)
    {
        settingWindow->close();
    }
    connectionUiController->cancelPendingCredentials();
    const auto legacy=coordinator->credentialSource().legacyCachePath;
    if (!legacy.isEmpty() && QFileInfo::exists(legacy) && !QFile::remove(legacy)) {
        PresentationHelpers::showMessage(this,tr("Delete incomplete"),tr("The legacy cache could not be removed. The connection was preserved. Check access permissions and retry."),PromptDialog::Tone::Warning);return;
    }
    if (!savedConnections->removeCurrentAndSwitchToDefault())
    {
        PresentationHelpers::showMessage(this, tr("Could not delete connection"), tr("The connection settings file could not be deleted."),PromptDialog::Tone::Warning);
        return;
    }

    currentConnectionId = savedConnections->currentConnectionId();
    settings = savedConnections->settings();
    upgradeSettings();
    resetConnectionUi();
    refreshConnectionMenu();
    qInfo().noquote() << tr("Connection deleted");
}

void MainWindow::upgradeSettings()
{
    const SettingsMigrationAction action = SettingsMigrator::prepare(*settings,
        currentConnectionId.isEmpty() && !savedConnections->usesOverrideConfiguration());
    if (action == SettingsMigrationAction::MigrateAutoStart)
    {
        if (!savedConnections->migrateAutoStartSetting(settings->value("Common/AutoStart", false).toBool())) {
            PresentationHelpers::showMessage(this, tr("Startup preference migration failed"), tr("The previous startup preference could not be saved. The old configuration is preserved for retry."),PromptDialog::Tone::Warning);
            return;
        }
    }
    if (action == SettingsMigrationAction::Failed || !SettingsMigrator::finish(*settings))
    {
        PresentationHelpers::showMessage(this, tr("Connection settings migration incomplete"), tr("The upgraded connection settings could not be saved. The previous settings were kept for retry."),PromptDialog::Tone::Warning);
    }
}

void MainWindow::updateVersionInfo()
{
    const VersionInfo &versionInfo = updateChecker->versionInfo();
    QString latest;
    switch(versionInfo.updateState){
    case VersionInfo::UpdateState::Checking:latest=tr("Checking…");break;
    case VersionInfo::UpdateState::Disabled:latest=tr("Disabled");break;
    case VersionInfo::UpdateState::Failed:latest=tr("Check failed");break;
    case VersionInfo::UpdateState::Ready:latest=versionInfo.uiLatest;break;
    }
    ui->checkUpdateAction->setToolTip(tr("Update status: %1").arg(latest));
}

void MainWindow::showNotification(const QString &title, const QString &content, QSystemTrayIcon::MessageIcon icon)
{
    if(!QSystemTrayIcon::isSystemTrayAvailable() || !QSystemTrayIcon::supportsMessages()){
        const auto tone = icon==QSystemTrayIcon::Warning ? PresentationHelpers::PromptDialog::Tone::Warning
                                                       : PresentationHelpers::PromptDialog::Tone::Information;
        auto *notice=new PresentationHelpers::PromptDialog(this,title,content,tone);
        notice->setAttribute(Qt::WA_DeleteOnClose);notice->setWindowModality(Qt::NonModal);notice->show();return;
    }
    disconnect(trayIcon, &QSystemTrayIcon::messageClicked, nullptr, nullptr);
    trayIcon->showMessage(
        title,
        content,
        icon,
        10000
    );

    connect(trayIcon, &QSystemTrayIcon::messageClicked, this, [&]()
    {
        disconnect(trayIcon, &QSystemTrayIcon::messageClicked, nullptr, nullptr);
        restoreWindow();
    });
}

void MainWindow::cleanUpWhenQuit()
{
    settings->sync();

    if (connectionSession->isActive() || systemProxySession->isBusy() || systemProxySession->needsCleanup() || coordinator->credentials()->isBusy())
        qWarning() << "Application exited before ordered cleanup completed";
}

void MainWindow::gracefullyQuit()
{
    connectionUiController->prepareForQuit();
}

MainWindow::~MainWindow()
{
    delete details;
    delete coordinator;
    coordinator = nullptr;

    delete ui;
    ui = nullptr;
}

void MainWindow::endSystemSession()
{
    // Cocoa can ask again when the final Qt quit is delivered after cleanup.
    if (exitReady) return;
    QEventLoop cleanup;
    bool settled=false;
    const auto finished=connect(this,&MainWindow::shutdownSettled,&cleanup,[&](bool) {settled=true;cleanup.quit();});
    QTimer deadline;deadline.setSingleShot(true);deadline.setInterval(16000);
    connect(&deadline,&QTimer::timeout,&cleanup,&QEventLoop::quit);
    setProperty("systemShutdown",true);
    gracefullyQuit();
    if (!settled) {deadline.start();cleanup.exec();}
    setProperty("systemShutdown",false);
    disconnect(finished);
}
