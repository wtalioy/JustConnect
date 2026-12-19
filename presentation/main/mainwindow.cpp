#include "mainwindow.h"

#include <QApplication>
#include <QCloseEvent>
#include <QDebug>
#include <QDesktopServices>
#include <QHash>
#include <QMenu>
#include <QSettings>
#include <QStyle>
#include <QTimer>

#include "application/applicationconstants.h"
#include "application/commandlineoptions.h"
#include "application/connectionsession.h"
#include "application/networkpolicysession.h"
#include "application/savedconnectionservice.h"
#include "application/systemproxysession.h"
#include "infrastructure/settings/savedconnectionstore.h"
#include "infrastructure/update/updatechecker.h"
#include "infrastructure/update/updateinstaller.h"
#include "presentation/appearance/applicationappearance.h"
#include "presentation/coordinators/connectionuicontroller.h"
#include "presentation/dialogs/applicationpreferencesdialog.h"
#include "presentation/dialogs/connectiondetailsdialog.h"
#include "presentation/dialogs/networkpolicywindow.h"
#include "presentation/dialogs/settingwindow/settingwindow.h"
#include "presentation/i18n/applicationlanguage.h"
#include "presentation/presentationhelpers.h"
#include "ui_mainwindow.h"

using PresentationHelpers::PromptDialog;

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

    upgradeSettings();
    const SavedConnectionStore preferences;
    if (!savedConnections->usesOverrideConfiguration() && !preferences.migrateUpdateCheck(*savedConnections->settings()))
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
    connectionSession = coordinator->connection();
    connectionSession->selectProfile(SavedConnectionService::routingMode(*savedConnections->settings()));
    systemProxySession = coordinator->systemProxy();
    connect(coordinator->credentials(),&CredentialAccess::configurationSaved,this,[this](const QString &path) {
        if (savedConnections->settings()->fileName()==path) refreshConnectionMenu();
    });
    connect(coordinator->credentials(),&CredentialAccess::temporarySignInStored,this,[this] {
        showNotification(tr("Sign-in kept until you quit"),
            tr("JustConnect could not use a system keyring. Set up a Secret Service keyring to keep future sign-ins after restarting."),
            QSystemTrayIcon::Information);
    },Qt::SingleShotConnection);
    setupUpdates();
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

    updateConnectionState(connectionSession->state());
    trayIcon->show();

    connect(connectionSession, &ConnectionSession::stateChanged, this,
            &MainWindow::updateConnectionState);
    connect(connectionSession, &ConnectionSession::progressChanged, this, [this] { updateConnectionState(connectionSession->state()); });
    connect(connectionSession, &ConnectionSession::observationsChanged, this, &MainWindow::updateMaintenanceDetails);

    connect(ui->exitAction, &QAction::triggered, this, &MainWindow::gracefullyQuit);
    connect(ui->preferencesAction,&QAction::triggered,this,&MainWindow::showApplicationPreferences);
    connect(ui->settingAction,&QAction::triggered,this,&MainWindow::showConnectionSettings);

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
        if (coordinator->credentials()->isBusy(savedConnections->settings()->fileName()) || connectionUiController->isConfigurationSaving()) {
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

    connect(ui->projectAction,&QAction::triggered,this,[] {
        QDesktopServices::openUrl(QUrl("https://github.com/" + ApplicationConstants::RepositoryName));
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
        coordinator->authenticationDialogs(),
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
        savedConnections->settings()->sync();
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
    const bool connectAtStartup=savedConnections->settings()->value("Common/ConnectAfterStart").toBool();
    if (afterUpdate ? startup==UpdateInstaller::ResumeOption && connectAtStartup
                    : connectAtStartup || arguments.contains("--connect"))
        connectionUiController->enableCampusAccess();

    if (updateFailed) QTimer::singleShot(0,this,[this,reason=arguments.value(2)] {
        showUpdateFailure(reason);
    });
    else if (!afterUpdate && preferences.checkUpdatesAtStartup())
    {
        updateChecker->check();
    }

    if (afterUpdate || !savedConnections->silentStartEnabled() || !QSystemTrayIcon::isSystemTrayAvailable()) show();
}

void MainWindow::changeEvent(QEvent *event)
{
    QMainWindow::changeEvent(event);
    if (event->type()!=QEvent::LanguageChange || !viewsInitialized) return;
    ui->retranslateUi(this);
    copyClashScriptAction->setText(tr("Copy Clash script"));
    removeClashScriptAction->setText(tr("Remove JustConnect rules…"));
    addConnectionAction->setText(tr("Add connection…"));
    renameConnectionAction->setText(tr("Rename connection…"));
    deleteConnectionAction->setText(tr("Delete connection…"));
    trayConnectionMenu->setTitle(tr("Connections"));
    trayShowAction->setText(tr("Show window"));
    trayCloseAction->setText(tr("Exit %1").arg(QApplication::applicationName()));
    connectionUiController->refreshActions();
    refreshConnectionMenu();
    updateVersionInfo();
    updateConnectionState(connectionSession->state());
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
    auto *button=ui->connectButton;
    if (button->property("primaryAction")==QVariant(primary)) return;
    button->setProperty("primaryAction",primary);
    if (button->testAttribute(Qt::WA_WState_Polished)) {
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

void MainWindow::restoreWindow()
{
    if (exitReady || property("systemShutdown").toBool()) return;
    PresentationHelpers::activateWindow(this);
    if (auto *dialog = QApplication::activeModalWidget()) PresentationHelpers::activateWindow(dialog);
}

void MainWindow::setupTrayIcon()
{
    trayIcon = new QSystemTrayIcon(this);
    trayIcon->setToolTip(QApplication::applicationName());

    trayConnectAction = new QAction(tr("Connect"), this);
    trayConnectionMenu = new QMenu(tr("Connections"), this);
    trayShowAction = new QAction(tr("Show window"), this);
    trayShowAction->setObjectName("trayShowAction");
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
    connect(trayIcon,&QSystemTrayIcon::messageClicked,this,&MainWindow::restoreWindow);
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

void MainWindow::showNotification(const QString &title, const QString &content, QSystemTrayIcon::MessageIcon icon)
{
    if (!QSystemTrayIcon::isSystemTrayAvailable() || !QSystemTrayIcon::supportsMessages()) {
        const auto tone = icon==QSystemTrayIcon::Warning ? PromptDialog::Tone::Warning : PromptDialog::Tone::Information;
        auto *notice=new PromptDialog(this,title,content,tone);
        notice->setAttribute(Qt::WA_DeleteOnClose);
        notice->show();
        return;
    }
    trayIcon->showMessage(title,content,icon,10000);
}

void MainWindow::cleanUpWhenQuit()
{
    savedConnections->settings()->sync();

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
