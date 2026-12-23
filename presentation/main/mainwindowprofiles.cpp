#include "mainwindow.h"

#include <QActionGroup>
#include <QFile>
#include <QFileInfo>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPushButton>
#include <QScreen>
#include <QTemporaryDir>
#include <QVBoxLayout>
#include <algorithm>
#include <memory>

#include "application/connectionsession.h"
#include "application/defaultsettings.h"
#include "application/savedconnectionservice.h"
#include "application/settingsmigrator.h"
#include "infrastructure/settings/savedconnectionstore.h"
#include "presentation/coordinators/connectionuicontroller.h"
#include "presentation/dialogs/connectiondetailsdialog.h"
#include "presentation/dialogs/settingwindow/settingwindow.h"
#include "presentation/presentationhelpers.h"
#include "presentation/widgets/alignedcheckbox.h"
#include "ui_mainwindow.h"

using PresentationHelpers::PromptDialog;

namespace {
QString defaultConnectionLabel(const QSettings &settings)
{
    const auto server = settings.value("JustConnect/ServerAddress").toString().trimmed();
    if (server.isEmpty()) return MainWindow::tr("Unnamed connection");
    return DefaultSettings::matchesBuiltInServer(server) ? MainWindow::tr("Fudan") : server;
}

}

std::optional<QString> MainWindow::requestConnectionName(const QString &initial,bool *reuseServer)
{
    const bool adding=initial.isEmpty();
    QDialog dialog(this);
    dialog.setObjectName("connectionNameDialog");
    dialog.setWindowTitle(adding ? tr("Add connection…") : tr("Rename connection…"));
    dialog.setMinimumWidth(qMin(400,dialog.screen()->availableGeometry().width()-32));
    auto *layout=new QVBoxLayout(&dialog);
    layout->setContentsMargins(26,24,26,24);
    layout->setSpacing(8);
    auto *label=new QLabel(tr("Connection name"),&dialog);
    label->setObjectName("connectionNameLabel");
    auto *name=new QLineEdit(initial,&dialog);
    name->setObjectName("connectionNameEdit");
    label->setBuddy(name);
    auto *hint=new QLabel(&dialog);
    hint->setObjectName("connectionNameHint");
    hint->setProperty("secondary",true);
    hint->setWordWrap(true);
    hint->setTextFormat(Qt::PlainText);
    layout->addWidget(label);
    layout->addWidget(name);
    layout->addWidget(hint);
    if (reuseServer) {
        auto *reuse=new AlignedCheckBox(tr("Use current server and sign-in method"),&dialog);
        reuse->setObjectName("reuseServerCheckBox");
        auto *scope=new QLabel(tr("Accounts, certificate settings and routing stay separate. Review them before connecting."),&dialog);
        scope->setProperty("secondary",true);
        scope->setWordWrap(true);
        scope->hide();
        reuse->setAccessibleDescription(scope->text());
        layout->addWidget(reuse);
        layout->addWidget(scope);
        connect(reuse,&QCheckBox::toggled,&dialog,[scope,reuseServer,&dialog](bool checked) {
            *reuseServer=checked;
            scope->setVisible(checked);
            dialog.layout()->activate();
            dialog.resize(dialog.width(),dialog.heightForWidth(dialog.width()));
        });
    }
    auto *cancel=new QPushButton(tr("Cancel"),&dialog);
    cancel->setObjectName("connectionNameCancel");
    cancel->setProperty("promptPrimary",false);
    auto *primary=new QPushButton(adding ? tr("Continue") : tr("Rename"),&dialog);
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
    connect(cancel,&QPushButton::clicked,&dialog,&QDialog::reject);
    connect(primary,&QPushButton::clicked,&dialog,&QDialog::accept);
    const auto existing=savedConnections->connections();
    const auto validate=[=] {
        const auto text=name->text().trimmed();
        const auto id=savedConnections->normalizeConnectionId(text);
        const bool automatic=adding && text.isEmpty();
        name->setToolTip(automatic ? tr("Automatic name") : QString());
        const bool taken=id!=initial && existing.contains(id);
        primary->setEnabled(automatic || (!id.isEmpty() && id!=initial && (adding || !taken)));
        QString help=tr("Use letters, numbers, underscores or hyphens.");
        if (!automatic && id.isEmpty()) help=tr("Enter a letter A–Z, a digit or a hyphen.");
        else if (taken) help=adding ? tr("A number will be added to keep both names.") : tr("This name is already in use.");
        else if (text!=id) help=tr("Will be saved as “%1”.").arg(id);
        const auto visible=hint->fontMetrics().elidedText(help,Qt::ElideMiddle,hint->width());
        hint->setText(visible);
        hint->setToolTip(visible==help ? QString() : help);
        name->setAccessibleDescription(help);
    };
    connect(name,&QLineEdit::textChanged,&dialog,validate);
    name->setFocus(Qt::OtherFocusReason);
    name->selectAll();
    dialog.ensurePolished();
    dialog.resize(dialog.minimumWidth(),dialog.heightForWidth(dialog.minimumWidth()));
    dialog.layout()->activate();
    validate();
    if (dialog.exec()!=QDialog::Accepted || !primary->isEnabled()) return std::nullopt;
    return savedConnections->normalizeConnectionId(name->text());
}

bool MainWindow::isSavingConnection() const
{
    return connectionUiController->isConfigurationSaving() || (settingWindow && settingWindow->isSaving());
}

void MainWindow::showConnectionSettings()
{
    if (connectionUiController->isConfigurationSaving()) {
        PresentationHelpers::showMessage(this,tr("Saving connection"),tr("Wait for the save to finish."));return;
    }
    if (!settingWindow) {
        if (!connectionSession->isActive()) connectionUiController->cancelPendingCredentials();
        settingWindow=new SettingWindow(this,coordinator->credentials(),coordinator->credentialSource());
        settingWindow->setObjectName("connectionSettingsDialog");
        const auto path=savedConnections->settings()->fileName();
        connect(settingWindow,&QDialog::accepted,this,[this,path] {
            if (savedConnections->settings()->fileName()==path)
                connectionSession->selectProfile(SavedConnectionService::routingMode(*savedConnections->settings()));
        });
        connect(settingWindow,&SettingWindow::connectRequested,this,[this,path] {
            if (savedConnections->settings()->fileName()==path) connectionUiController->enableCampusAccess();
        },Qt::QueuedConnection);
    }
    settingWindow->setProfileEditable(!connectionSession->isActive());
    PresentationHelpers::activateWindow(settingWindow);
}

void MainWindow::resetConnectionUi()
{
    connectionUiController->cancelPendingCredentials();
    connectionSession->selectProfile(SavedConnectionService::routingMode(*savedConnections->settings()));
    refreshConnectionMenu();
    details->resetLog();
}

QString MainWindow::connectionName() const
{
    const auto &settings=*savedConnections->settings();
    if (savedConnections->usesOverrideConfiguration()) return QFileInfo(settings.fileName()).completeBaseName();
    const auto id=savedConnections->currentConnectionId();
    return id.isEmpty() ? defaultConnectionLabel(settings) : id;
}

void MainWindow::updateConnectionSummary(const QString &name)
{
    const auto server = savedConnections->settings()->value("JustConnect/ServerAddress").toString().trimmed();
    ui->profileMenuButton->setText(name);
    ui->profileMenuButton->setAccessibleName(tr("Current connection: %1").arg(name));
    ui->profileMenuButton->setToolTip(server.isEmpty() || server == name ? name : name + "\n" + server);
    details->setConnectionSummary(QStringLiteral("aTrust · ") + name + (server.isEmpty()
        ? QStringLiteral(" · ") + tr("No server configured")
        : server == name ? QString() : QStringLiteral(" · ") + server));
}

void MainWindow::setupConnectionMenu()
{
    // Cocoa uses separate menu surfaces. Share their actions instead of sharing submenus.
    auto *popup = new QMenu(ui->profileMenuButton);
    ui->profileMenuButton->setMenu(popup);
    switchGroup = new QActionGroup(ui->profileMenu);
    connect(switchGroup,&QActionGroup::triggered,this,[this](QAction *action) {
        switchConnection(action->data().toString());
    });
    connectionActionsSeparator = ui->profileMenu->addSeparator();
    ui->profileMenu->addAction(ui->settingAction);
    addConnectionAction = ui->profileMenu->addAction(tr("Add connection…"));
    renameConnectionAction = ui->profileMenu->addAction(tr("Rename connection…"));
    renameConnectionAction->setObjectName("renameConnectionAction");
    deleteConnectionAction = ui->profileMenu->addAction(tr("Delete connection…"));
    deleteConnectionAction->setObjectName("deleteConnectionAction");
    ui->profileMenu->addSeparator();
    setupClashActions();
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
    const auto name = connectionName();
    updateConnectionSummary(name);
    auto connectionIds = savedConnections->connections();
    connectionIds.prepend(QString());
    const auto actions = switchGroup->actions();
    const bool rebuild = actions.size() != connectionIds.size()
        || !std::equal(actions.cbegin(), actions.cend(), connectionIds.cbegin(),
            [](const QAction *action, const QString &id) { return action->data().toString() == id; });
    const bool overrideConfiguration = savedConnections->usesOverrideConfiguration();
    const auto currentId=savedConnections->currentConnectionId();
    const auto defaultName = currentId.isEmpty() && !overrideConfiguration
        ? name
        : defaultConnectionLabel(QSettings(SavedConnectionStore().connectionPath({}), QSettings::IniFormat));
    if (rebuild) {
        qDeleteAll(actions);
        for (const auto &id : connectionIds) {
            auto *action=switchGroup->addAction(id);
            action->setData(id);
            action->setCheckable(true);
        }
        const auto choices=switchGroup->actions();
        ui->profileMenu->insertActions(connectionActionsSeparator,choices);
        ui->profileMenuButton->menu()->insertActions(connectionActionsSeparator,choices);
        trayConnectionMenu->addActions(choices);
    }
    for (auto *action : switchGroup->actions()) {
        const auto id=action->data().toString();
        if (id.isEmpty()) action->setText(defaultName);
        action->setChecked(!overrideConfiguration && id==currentId);
    }

    updateClashExport();
    const bool currentProfileIsManaged = !currentId.isEmpty() && !overrideConfiguration;
    renameConnectionAction->setEnabled(currentProfileIsManaged);
    deleteConnectionAction->setEnabled(currentProfileIsManaged);
}

void MainWindow::switchConnection(const QString &connectionId)
{
    if (!savedConnections->usesOverrideConfiguration() && connectionId == savedConnections->currentConnectionId()) return;

    if (connectionSession->isActive())
    {
        PresentationHelpers::showMessage(this, tr("Could not switch connection"), tr("Disconnect before switching connections."),PromptDialog::Tone::Warning);
        refreshConnectionMenu();
        return;
    }

    if (isSavingConnection()) {
        PresentationHelpers::showMessage(this,tr("Saving connection"),tr("Wait for the save before switching connections."));refreshConnectionMenu();return;
    }
    if (settingWindow) settingWindow->close();

    if (!savedConnections->switchTo(connectionId))
    {
        PresentationHelpers::showMessage(this,tr("Could not switch connection"),tr("Could not save the current connection or read the selected connection. Check the file permissions and contents."),PromptDialog::Tone::Warning);
        refreshConnectionMenu();
        return;
    }

    upgradeSettings();
    resetConnectionUi();

    qInfo().noquote() << tr("Switched connection");
}

void MainWindow::createConnection()
{
    if (isSavingConnection()) {
        PresentationHelpers::showMessage(this,tr("Saving connection"),tr("Wait for the save before adding a connection."));return;
    }
    if (connectionSession->isActive())
    {
        PresentationHelpers::showMessage(this, tr("Could not add connection"), tr("Disconnect before adding a connection."),PromptDialog::Tone::Warning);
        return;
    }

    const auto current=SavedConnectionService::load(*savedConnections->settings());
    bool reuseServer=false;
    const auto name=requestConnectionName({},
        current.endpoint.server.isEmpty() || current.endpoint.authType.isEmpty() ? nullptr : &reuseServer);
    if (!name) return;

    const auto draft=std::make_shared<QTemporaryDir>();
    if (!draft->isValid())
    {
        PresentationHelpers::showMessage(this, tr("Could not add connection"), tr("The new connection could not be created."),PromptDialog::Tone::Critical);
        return;
    }
    QSettings draftSettings(draft->filePath("connection.ini"),QSettings::IniFormat);
    DefaultSettings::reset(draftSettings);
    if (reuseServer) {
        const auto &settings=*savedConnections->settings();
        auto values=DefaultSettings::schoolTemplate(settings);
        // A local draft can retain the selected gateway method, unlike an exported template.
        for (const auto *key : {"JustConnect/AuthID","JustConnect/AuthSubType","JustConnect/LoginDomain",DefaultSettings::SignInMethodName})
            values.insert(key,settings.value(key).toString());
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
        resetConnectionUi();
        return true;
    });
    settingWindow->setObjectName("connectionSettingsDialog");
    connect(settingWindow,&SettingWindow::connectRequested,connectionUiController,&ConnectionUiController::enableCampusAccess,Qt::QueuedConnection);
    PresentationHelpers::activateWindow(settingWindow);
}

void MainWindow::renameCurrentConnection()
{
    if (coordinator->credentials()->isBusy(savedConnections->settings()->fileName()) || isSavingConnection()) {
        PresentationHelpers::showMessage(this,tr("Secure storage is busy"),tr("Wait for the current operation before renaming."));return;
    }
    const auto name=requestConnectionName(savedConnections->currentConnectionId());
    if (!name) return;
    if (connectionSession->isActive())
    {
        PresentationHelpers::showMessage(this, tr("Could not rename connection"), tr("Disconnect before renaming a connection."),PromptDialog::Tone::Warning);
        return;
    }

    if (settingWindow) settingWindow->close();
    connectionUiController->cancelPendingCredentials();
    const auto source=coordinator->credentialSource();
    coordinator->credentials()->migrate(source).then(this,[this,source,normalizedName=*name](const CredentialResult &result) {
        if (!CredentialAccess::matches(source,*savedConnections->settings())) return;
        if (!result.succeeded()) {PresentationHelpers::showMessage(this,tr("Rename incomplete"),PresentationHelpers::credentialOperationMessage(result.status)+tr("\nComplete the legacy credential migration first, or add a new connection."),PromptDialog::Tone::Warning);return;}
        if (!savedConnections->renameCurrent(normalizedName)) {PresentationHelpers::showMessage(this,tr("Could not rename connection"),tr("The name is already in use or the connection cannot be renamed."),PromptDialog::Tone::Warning);return;}
        refreshConnectionMenu();
        details->resetLog();
        qInfo().noquote()<<tr("Connection renamed");
    });
}

void MainWindow::deleteCurrentConnection()
{
    if (savedConnections->usesOverrideConfiguration()) {PresentationHelpers::showMessage(this,tr("Could not delete connection"),tr("External connections cannot be deleted here."),PromptDialog::Tone::Warning);return;}
    if (coordinator->credentials()->isBusy(savedConnections->settings()->fileName()) || isSavingConnection()) {
        PresentationHelpers::showMessage(this,tr("Secure storage is busy"),tr("Wait for the current operation before deleting the connection."));return;
    }
    const auto currentId=savedConnections->currentConnectionId();
    if (currentId.isEmpty())
    {
        PresentationHelpers::showMessage(this, tr("Could not delete connection"), tr("The primary connection cannot be deleted."),PromptDialog::Tone::Warning);
        return;
    }

    if (!PresentationHelpers::actionPrompt(this,tr("Delete connection"),
        tr("Delete “%1”?").arg(currentId) + "\n\n" +
        tr("This removes its settings and old cache. Clear saved credentials and sign-ins first if you want them removed too."),
        tr("Delete"))) return;

    if (connectionSession->isActive())
    {
        PresentationHelpers::showMessage(this, tr("Could not delete connection"), tr("Disconnect before deleting a connection."),PromptDialog::Tone::Warning);
        return;
    }
    if (settingWindow) settingWindow->close();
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

    upgradeSettings();
    resetConnectionUi();
    qInfo().noquote() << tr("Connection deleted");
}

void MainWindow::upgradeSettings()
{
    auto &settings=*savedConnections->settings();
    const SettingsMigrationAction action = SettingsMigrator::prepare(settings,
        savedConnections->currentConnectionId().isEmpty() && !savedConnections->usesOverrideConfiguration());
    if (action == SettingsMigrationAction::MigrateAutoStart)
    {
        if (!savedConnections->migrateAutoStartSetting(settings.value("Common/AutoStart", false).toBool())) {
            PresentationHelpers::showMessage(this, tr("Startup preference migration failed"), tr("The previous startup preference could not be saved. The old configuration is preserved for retry."),PromptDialog::Tone::Warning);
            return;
        }
    }
    if (action == SettingsMigrationAction::Failed || !SettingsMigrator::finish(settings))
    {
        PresentationHelpers::showMessage(this, tr("Connection settings migration incomplete"), tr("The upgraded connection settings could not be saved. The previous settings were kept for retry."),PromptDialog::Tone::Warning);
    }
}
