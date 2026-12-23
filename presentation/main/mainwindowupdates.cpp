#include "mainwindow.h"

#include <QApplication>
#include <QDesktopServices>
#include <QMessageBox>
#include <QPushButton>
#include <QSettings>
#include <QSysInfo>

#include "application/applicationconstants.h"
#include "application/connectionsession.h"
#include "application/savedconnectionservice.h"
#include "infrastructure/update/updatechecker.h"
#include "infrastructure/update/updateinstaller.h"
#include "presentation/coordinators/connectionuicontroller.h"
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
}

void MainWindow::setupUpdates()
{
    updateChecker = coordinator->updates();
    updateVersionInfo();
    connect(updateChecker, &UpdateChecker::versionInfoChanged, this, &MainWindow::updateVersionInfo);
    connect(ui->checkUpdateAction,&QAction::triggered,this,[this] {
        updateChecker->check(UpdateChecker::CheckMode::Manual);
    });

    using CheckResult = UpdateChecker::CheckResult;
    using CheckMode = UpdateChecker::CheckMode;
    connect(updateChecker, &UpdateChecker::checkFinished, this, [this](CheckResult result, CheckMode mode, const QString &latestVersion) {
        const bool install=result==CheckResult::InstallableUpdate;
        const bool available=install || result==CheckResult::UpdateAvailable;
        if (!available && mode!=CheckMode::Manual) return;
        const bool offer=available || result==CheckResult::ReleaseInfo;
        const auto currentVersion = QApplication::applicationVersion();
        QString title,description,action;
        auto tone = PromptDialog::Tone::Update;
        const bool interrupt=install && connectionSession->isActive();
        const bool reconnect=install && connectionSession->state()==ConnectionState::Running
            && !savedConnections->usesOverrideConfiguration() && savedConnections->settings()->value("Common/ConnectAfterStart").toBool();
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
}

void MainWindow::showUpdateFailure(const QString &reason)
{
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
