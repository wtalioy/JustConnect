#include "mainwindow.h"

#include <QAccessible>
#include <QApplication>
#include <QClipboard>
#include <QMenu>
#include <QtConcurrentRun>

#include "application/networkpolicysession.h"
#include "application/connectionsession.h"
#include "presentation/dialogs/connectiondetailsdialog.h"
#include "presentation/presentationhelpers.h"
#include "ui_mainwindow.h"

using PresentationHelpers::PromptDialog;

void MainWindow::setupClashActions()
{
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
    for (auto *menu:{ui->profileMenuButton->menu(),ui->profileMenu}) connect(menu,&QMenu::aboutToShow,this,[this] {
        removeClashScriptAction->setVisible(ClashExtension::hasIntegration(ClashExtension::vergeGlobalScriptPath()));
        updateClashExport();
    });
    connect(connectionSession,&ConnectionSession::stateChanged,this,&MainWindow::updateClashExport);
    connect(coordinator->networkPolicy(),&NetworkPolicySession::changed,this,&MainWindow::updateClashExport);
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
    ui->statusHintLabel->show();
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
