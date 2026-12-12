#include "settingwindow.h"
#include "ui_settingwindow.h"
#include "presentation/widgets/alignedcheckbox.h"
#include <algorithm>
#include <QComboBox>
#include <QCoreApplication>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QEvent>
#include <QSignalBlocker>
#include <QLabel>
#include <QLocale>
#include <QMenu>
#include <QFile>
#include <QFileDialog>
#include <QPushButton>
#include <QSettings>
#include <QScrollBar>
#include <QShowEvent>
#include <QTemporaryDir>
#include <QTextDocument>
#include <QTimer>
#include <QJsonArray>
#include <QVBoxLayout>
#include "application/defaultsettings.h"
#include "infrastructure/coreengine/embeddedcoreengine.h"
#include "application/settingsmigrator.h"
#include "application/savedconnectionservice.h"
#include "application/authmethodsquery.h"
#include "presentation/coordinators/controllerselectioncoordinator.h"
#include "presentation/presentationhelpers.h"

using PresentationHelpers::PromptDialog;

namespace {
constexpr int QueryProgressMinimumMs=250;
constexpr struct {
    const char *type;
    const char *label;
} DefaultAuthChoices[]{
    {"psw", QT_TRANSLATE_NOOP("SettingWindow", "Password")},
    {"smsCheckCode", QT_TRANSLATE_NOOP("SettingWindow", "SMS code")},
    {"cas", QT_TRANSLATE_NOOP("SettingWindow", "CAS")},
    {"httpsOauth2", QT_TRANSLATE_NOOP("SettingWindow", "Web sign-in")},
};

QString defaultAuthLabel(const QString &type)
{
    for (const auto &choice : DefaultAuthChoices)
        if (type==QLatin1StringView(choice.type)) return QCoreApplication::translate("SettingWindow",choice.label);
    return type;
}
}

SettingWindow::SettingWindow(QWidget *parent,CredentialAccess *credentials,const CredentialSource &source,
    CoreEngine *queryEngine,DraftPublisher publishDraft)
    : QDialog(parent),ui(new Ui::SettingWindow),publishDraft(std::move(publishDraft)),
      settings(source.path,QSettings::IniFormat),credentials(credentials),credentialSource(source) {
    ui->setupUi(this);
    saveButton=ui->buttonBox->addButton(QString(),QDialogButtonBox::AcceptRole);
    saveButton->setObjectName("saveProfileButton");saveButton->setDefault(true);
    dismissButton=ui->buttonBox->addButton(QString(),QDialogButtonBox::RejectRole);
    dismissButton->setObjectName("dismissSettingsButton");
    // Align both groups by their styled rectangles, without native button-box insets.
    ui->buttonBox->setAttribute(Qt::WA_LayoutUsesWidgetRect);
    ui->buttonBox->layout()->setContentsMargins(0,0,0,0);
    for (auto *button : {ui->importPushButton,ui->exportPushButton,ui->resetDefaultPushButton,saveButton,dismissButton})
        button->setAttribute(Qt::WA_LayoutUsesWidgetRect);
    profileHint=new QLabel(this);profileHint->setObjectName("profileReadOnlyHint");profileHint->setWordWrap(true);profileHint->setProperty("secondary",true);profileHint->hide();
    profileHint->setContentsMargins(0,0,ui->footerLayout->contentsMargins().right(),0);
    ui->dialogLayout->insertWidget(0,profileHint);
    setWindowModality(Qt::WindowModal); setAttribute(Qt::WA_DeleteOnClose);
    serverEditor = new ServerSettingsWidget(ui->authForm,ui->networkGroup);
    ui->networkLayout->addWidget(serverEditor);
    serverEditor->setEndpointTabOrder(ui->loginTab,ui->authTypeComboBox);
    setTabOrder(ui->authTypeComboBox,ui->loadAuthQueryButton);
    authQuery=new AuthMethodsQuery(queryEngine ? queryEngine : new EmbeddedCoreEngine,this);
    controllerSelection=new ControllerSelectionCoordinator(this,this);
    queryStatus=new QLabel(this);queryStatus->setObjectName("authQueryStatus");queryStatus->setWordWrap(true);queryStatus->hide();
    ui->authLayout->addWidget(queryStatus);
    connect(authQuery,&AuthMethodsQuery::settled,this,[this]{finishQueryPresentation();});
    connect(authQuery,&AuthMethodsQuery::ready,this,[this](const QJsonArray &methods) {
        if (closed) return;
        if (methods.isEmpty()) {
            queryStatusText=QT_TR_NOOP("No sign-in methods are available.");
            queryStatus->setText(tr(queryStatusText));
            queryStatus->setVisible(!querying);
            return;
        }
        QSignalBlocker blocker(ui->authTypeComboBox);
        auto currentMethod=ui->authTypeComboBox->currentData(Qt::UserRole+1).toJsonObject();
        ui->authTypeComboBox->clear();
        int selected=-1;
        for (const auto &entry:methods) {
            const auto method=entry.toObject();auto type=method["type"].toString();
            if (type.startsWith("auth/")) type.remove(0,5);
            ui->authTypeComboBox->addItem(QString{},type);
            const int index=ui->authTypeComboBox->count()-1;
            ui->authTypeComboBox->setItemData(index,method,Qt::UserRole+1);
            if (type==selectedAuthType && method["domain"].toString()==selectedAuthDomain
                && method["auth_id"].toString()==selectedAuthId && method["sub_type"].toString()==selectedAuthSubType)
                selected=index;
        }
        const bool keptPreviousChoice=selected<0 && !selectedAuthType.isEmpty();
        if (keptPreviousChoice) {
            selected=0;
            currentMethod["previousChoice"]=true;
            ui->authTypeComboBox->insertItem(selected,QString{},selectedAuthType);
            ui->authTypeComboBox->setItemData(selected,currentMethod,Qt::UserRole+1);
        } else if (selected<0 && methods.size()==1) selected=0;
        updateMethodLabels();
        ui->authTypeComboBox->setCurrentIndex(selected);
        blocker.unblock();
        emit ui->authTypeComboBox->currentIndexChanged(selected);
        showQueryResults=methods.size()>1 || keptPreviousChoice;
        queryStatusText=showQueryResults ? nullptr : QT_TR_NOOP("Loaded the server’s sign-in method.");
        if (queryStatusText) queryStatus->setText(tr(queryStatusText));
        queryStatus->setVisible(queryStatusText && !querying);
        showQueriedMethods();
    });
    connect(authQuery,&AuthMethodsQuery::failed,this,[this](ConnectionError error) {
        if (closed) return;
        switch (error) {
        case ConnectionError::PERMISSION_DENIED: queryStatusText=QT_TR_NOOP("Network permission was denied. Check interface access or authorization.");break;
        case ConnectionError::TLS_TRUST: queryStatusText=QT_TR_NOOP("The server certificate is not trusted or does not match. Check the address, system time and campus CA.");break;
        case ConnectionError::TLS_PROTOCOL: queryStatusText=QT_TR_NOOP("TLS negotiation failed. Check the server port and TLS compatibility.");break;
        case ConnectionError::NETWORK_FAILED: queryStatusText=QT_TR_NOOP("Connection failed. Check DNS, connectivity and the server address.");break;
        case ConnectionError::TIMED_OUT: queryStatusText=QT_TR_NOOP("The query timed out. Check your network and retry.");break;
        case ConnectionError::AUTHENTICATION_CHANGED: queryStatusText=QT_TR_NOOP("Sign-in options changed. Reload from the server.");break;
        default: queryStatusText=QT_TR_NOOP("Could not query sign-in methods. Check the server and connection, then retry.");break;
        }
        queryStatus->setText(tr(queryStatusText));queryStatus->setVisible(!querying);
    });
    credentialStatus=new QLabel(ui->credentialsGroup);credentialStatus->setObjectName("credentialStatusLabel");credentialStatus->setWordWrap(true);
    ui->credentialsLayout->addWidget(credentialStatus);
    linkedAccount=new QLabel(ui->credentialsGroup);
    linkedAccount->setObjectName("linkedAccountLabel");
    linkedAccount->setTextFormat(Qt::PlainText);
    linkedAccount->setWordWrap(true);
    ui->credentialsLayout->addWidget(linkedAccount);
    rememberAuthentication=new AlignedCheckBox(ui->credentialsGroup);
    // Keep macOS layout-item insets from shifting the entire form above these controls.
    rememberAuthentication->setAttribute(Qt::WA_LayoutUsesWidgetRect);
    rememberAuthentication->setObjectName("rememberAuthenticationCheckBox");
    ui->credentialsLayout->addWidget(rememberAuthentication);
    clearCredentialButton=new QPushButton(ui->credentialsGroup);clearCredentialButton->setObjectName("clearCredentialButton");clearCredentialButton->setAutoDefault(false);
    clearCredentialButton->setAttribute(Qt::WA_LayoutUsesWidgetRect);
    PresentationHelpers::setButtonIcon(clearCredentialButton,":/resource/clear.svg");
    ui->credentialsLayout->addWidget(clearCredentialButton,0,Qt::AlignLeft);
    connect(clearCredentialButton,&QPushButton::clicked,this,&SettingWindow::clearCredentials);
    connect(this,&QDialog::finished,this,[this]{closed=true;++loadGeneration;});
    loadSettings(settings);
    connect(serverEditor,&ServerSettingsWidget::serverChanged,this,[this] {
        cancelQuery();
        clearDraftCredentials();
        selectedAuthId.clear(); selectedAuthSubType.clear(); selectedAuthDomain.clear();
        selectedAuthType.clear();selectedAuthName.clear();
        resetAuthChoices();
        updateAuthFields();
    });
    for (auto *field : {ui->usernameLineEdit,ui->countryCodeLineEdit,ui->phoneNumberLineEdit})
        connect(field,&QLineEdit::textChanged,this,[this]{ clearDraftCredentials();updateAuthFields(); });
    connect(rememberAuthentication,&QCheckBox::toggled,this,&SettingWindow::updateAuthFields);
    connect(ui->authTypeComboBox,&QComboBox::currentIndexChanged,this,[this](int index) {
        ui->authTypeComboBox->setToolTip(ui->authTypeComboBox->itemData(index,Qt::ToolTipRole).toString());
        const auto type=ui->authTypeComboBox->itemData(index).toString();
        const auto method=ui->authTypeComboBox->itemData(index,Qt::UserRole+1).toJsonObject();
        const auto id=method["auth_id"].toString(),subtype=method["sub_type"].toString(),domain=method["domain"].toString();
        if (type!=selectedAuthType || id!=selectedAuthId || subtype!=selectedAuthSubType || domain!=selectedAuthDomain) clearDraftCredentials();
        selectedAuthId=id;selectedAuthSubType=subtype;selectedAuthDomain=domain;
        selectedAuthType=type;selectedAuthName=method["name"].toString();
        updateAuthFields();
    });
    PresentationHelpers::setButtonIcon(ui->loadAuthQueryButton,":/resource/refresh.svg");
    connect(ui->loadAuthQueryButton,&QPushButton::clicked,this,&SettingWindow::queryMethods);
    PresentationHelpers::setButtonIcon(ui->cancelAuthQueryButton,":/resource/stop.svg");
    connect(ui->cancelAuthQueryButton,&QPushButton::clicked,this,&SettingWindow::cancelQuery);
    connect(saveButton,&QPushButton::clicked,this,&SettingWindow::saveSettings);
    PresentationHelpers::setButtonIcon(ui->importPushButton,":/resource/import.svg");
    PresentationHelpers::setButtonIcon(ui->exportPushButton,":/resource/export.svg");
    PresentationHelpers::setButtonIcon(ui->resetDefaultPushButton,":/resource/undo.svg");
    connect(ui->resetDefaultPushButton,&QPushButton::clicked,this,[this] {
        if (!PresentationHelpers::actionPrompt(this,tr("Reset draft"),
            tr("Reset this draft to its defaults? Changes take effect after saving."),tr("Reset"))) return;
        QTemporaryDir folder;
        if (!folder.isValid()) { PresentationHelpers::showMessage(this,tr("Reset failed"),tr("Could not create temporary connection settings."),PromptDialog::Tone::Warning); return; }
        QSettings draft(folder.filePath("defaults.ini"),QSettings::IniFormat);
        DefaultSettings::reset(draft);
        if (serverEditor->isBuiltIn()) DefaultSettings::applyBuiltInConnection(draft);
        loadSettings(draft);
    });
    connect(ui->importPushButton,&QPushButton::clicked,this,[this] {
        const auto path=QFileDialog::getOpenFileName(this,tr("Import connection settings"),{},tr("INI files (*.ini)"));
        if (path.isEmpty()) return;
        QTemporaryDir folder;
        QSettings source(path,QSettings::IniFormat);
        if (!folder.isValid() || source.status()!=QSettings::NoError) { PresentationHelpers::showMessage(this,tr("Import failed"),tr("Could not read these connection settings."),PromptDialog::Tone::Warning); return; }
        QSettings draft(folder.filePath("import.ini"),QSettings::IniFormat);
        int ignored=0;
        if (!SettingsMigrator::publicDraft(source,draft,&ignored)) {
            PresentationHelpers::showMessage(this,tr("Import failed"),tr("Could not import these connection settings. Your draft was preserved."),PromptDialog::Tone::Warning); return;
        }
        if (confirmImport(draft,ignored)) loadSettings(draft);
    });
    using Scope=DefaultSettings::ExportScope;
    auto *exportMenu=new QMenu(ui->exportPushButton);
    ui->exportPushButton->setMenu(exportMenu);
    const auto exportSettings=[this](Scope scope) {
        const bool school=scope==Scope::SchoolTemplate;
        const auto title=school ? tr("Export saved school template") : tr("Export saved personal settings");
        const auto path=QFileDialog::getSaveFileName(this,title,{},tr("INI files (*.ini)"));
        if (path.isEmpty()) return;
        settings.sync();
        if (school) {
            const auto endpoint=SavedConnectionService::load(DefaultSettings::schoolTemplate(settings));
            if (endpoint.endpoint.authType.isEmpty() || EmbeddedCoreEngine::validateConfiguration(endpoint)!=ConnectionError::NONE)
                return PresentationHelpers::showMessage(this,tr("Export failed"),tr("Save a valid server and sign-in method before sharing a template."),PromptDialog::Tone::Warning);
        }
        if (settings.status()!=QSettings::NoError || !SettingsMigrator::readableFile(settings.fileName()) || !DefaultSettings::exportTo(settings,path,scope))
            PresentationHelpers::showMessage(this,tr("Export failed"),tr("Could not export the connection settings. Choose a different file."),PromptDialog::Tone::Warning);
    };
    connect(exportMenu,&QMenu::aboutToShow,this,[this,exportMenu,exportSettings] {
        exportMenu->clear();
        exportMenu->addAction(tr("School template · server and sign-in type"),this,[exportSettings]{ exportSettings(Scope::SchoolTemplate); });
        exportMenu->addAction(tr("Personal settings · includes account details"),this,[exportSettings]{ exportSettings(Scope::Personal); });
    });
    if (this->publishDraft) ui->exportPushButton->setEnabled(false);
    else readCredentials();
    resize(640,680);
}
SettingWindow::~SettingWindow() { delete ui; }

void SettingWindow::showEvent(QShowEvent *event)
{
    if (!opened && !event->spontaneous()) {
        opened=true;
        // Establish the viewport and its focus before the native window can paint.
        ui->dialogLayout->activate();
        ui->loginTabLayout->activate();
        ui->loginTab->setFocus(Qt::OtherFocusReason);
        ui->loginTab->verticalScrollBar()->setValue(0);
    }
    QDialog::showEvent(event);
}

void SettingWindow::changeEvent(QEvent *event) {
    QDialog::changeEvent(event);
    if(event->type()==QEvent::LanguageChange) retranslate();
}
void SettingWindow::retranslate() {
    QSignalBlocker authBlocker(ui->authTypeComboBox);
    ui->retranslateUi(this);
    const auto forms=ui->loginTabContents->findChildren<QFormLayout *>();
    QList<QWidget *> labels;int labelWidth=0;
    for (auto *form:forms) {
        for (int row=0;row<form->rowCount();++row) {
            auto *item=form->itemAt(row,QFormLayout::LabelRole);
            if (auto *label=item ? item->widget() : nullptr) {
                label->setMinimumWidth(0);
                label->setSizePolicy(QSizePolicy::Preferred,QSizePolicy::Expanding);
                labels.append(label);labelWidth=qMax(labelWidth,label->sizeHint().width());
            }
        }
    }
    for (auto *label:labels) label->setMinimumWidth(labelWidth);
    PresentationHelpers::passwordVisibilityAction(ui->passwordLineEdit);
    PresentationHelpers::passwordVisibilityAction(ui->totpSecretLineEdit);
    ui->authTypeComboBox->setPlaceholderText(tr("Choose a sign-in method"));
    updateMethodLabels();
    if (queryStatusText) queryStatus->setText(tr(queryStatusText));
    rememberAuthentication->setText(tr("Remember authentication"));
    auto rememberHelp=tr("Resume sign-in while the server allows it. Turning this off stops saving and reusing sign-ins. Choose Clear current account cache to delete the saved sign-in.");
#ifdef Q_OS_MACOS
    rememberHelp+=QStringLiteral("\n\n")+tr("If macOS cannot read the saved sign-in from Keychain, JustConnect will ask you to sign in to campus again.");
#elif defined(Q_OS_LINUX)
    rememberHelp+=QStringLiteral("\n\n")+tr("Without a Secret Service keyring, sign-ins are kept only until you quit.");
#endif
    rememberAuthentication->setToolTip(rememberHelp);
    ui->passwordLineEdit->setPlaceholderText(tr("Leave blank to keep saved"));
    ui->totpSecretLineEdit->setPlaceholderText(tr("Optional. Leave blank to keep saved key."));
    clearCredentialButton->setText(tr("Clear saved credentials…"));
    credentialStatus->setText(credentialStatusText ? tr(credentialStatusText) : PresentationHelpers::credentialOperationMessage(credentialLoadStatus));
    updateAuthFields();
    updateBusy();
}

bool SettingWindow::confirmImport(const QSettings &draft,int ignored)
{
    const auto current=publicChanges();
    const auto imported=DefaultSettings::publicValues(draft);
    const auto changed=[&](std::initializer_list<const char *> keys) {
        return std::any_of(keys.begin(),keys.end(),[&](auto key){return imported.value(key).toString()!=current.value(key).toString();});
    };
    QStringList groups;
    if (changed({"JustConnect/ServerAddress","JustConnect/ServerPort","JustConnect/ConnectionKind"})) groups<<tr("server");
    if (changed({"JustConnect/AuthType","JustConnect/AuthID","JustConnect/AuthSubType","JustConnect/LoginDomain",DefaultSettings::SignInMethodName}))
        groups<<tr("sign-in method");
    if (changed({"Credential/Username","JustConnect/PhoneCountryCode","JustConnect/PhoneNumber",DefaultSettings::RememberAuthentication}))
        groups<<tr("account");
    if (changed({"JustConnect/TLSVerify","JustConnect/TLSCAPEM","JustConnect/AllowUnverifiedNodes"})) groups<<tr("certificate trust");
    if (changed({"Common/ConnectAfterStart","Common/AutoReconnect","Common/ReconnectTime"})) groups<<tr("startup and reconnect");
    if (changed({DefaultSettings::RoutingModeKey,DefaultSettings::HTTPPortKey,DefaultSettings::SocksPortKey,DefaultSettings::AdditionalClashTargets,
        DefaultSettings::DomainDnsRules,"JustConnect/KeepAliveMode","JustConnect/KeepAliveURL","JustConnect/DNSTTL","JustConnect/DisableRemoteDNS",
        "JustConnect/LocalDNSServer","JustConnect/SecondaryDNS","JustConnect/BindInterface","JustConnect/AutoDetectInterface"}))
        groups<<tr("routing and DNS");
    QStringList summary{tr("Replace the current draft? Unsaved edits will be lost. Review the imported settings before saving.")};
    if (!groups.isEmpty()) summary<<tr("Changes · %1").arg(QLocale().createSeparatedList(groups));
    if (ignored) summary<<tr("Private or unsupported entries ignored · %1").arg(ignored);
    if (!imported.value("JustConnect/TLSVerify").toBool()) summary<<tr("This file turns off server certificate verification.");
    if (imported.value("JustConnect/AllowUnverifiedNodes").toBool()) summary<<tr("This file skips tunnel verification.");
    return PresentationHelpers::actionPrompt(this,tr("Review import"),summary.join("\n\n"),tr("Import into draft"),PromptDialog::Tone::Warning);
}

void SettingWindow::loadSettings(const QSettings &source) {
    cancelQuery();
    const QSignalBlocker methodBlocker(ui->authTypeComboBox);
    ++loadGeneration;loading=false;savePending=false;updateBusy();
    draftValues=DefaultSettings::publicValues(source);
    draftValues.remove("Common/ConfigVersion"); // Schema revisions belong to SettingsMigrator.
    serverEditor->load(source);
    ui->usernameLineEdit->setText(source.value("JustConnect/AuthType","psw")=="psw" ? source.value("Credential/Username").toString() : QString());
    rememberAuthentication->setChecked(source.value(DefaultSettings::RememberAuthentication,DefaultSettings::RememberAuthenticationByDefault).toBool());
    clearDraftCredentials();
    const bool needsSignInMethod = source.value("Common/NeedsConfiguration").toBool()
        || serverEditor->serverAddress().isEmpty();
    const auto method = needsSignInMethod ? QString() : source.value("JustConnect/AuthType", "psw").toString();
    selectedAuthId = method.isEmpty() ? QString() : source.value("JustConnect/AuthID").toString();
    selectedAuthSubType = method.isEmpty() ? QString() : source.value("JustConnect/AuthSubType").toString();
    selectedAuthDomain = method.isEmpty() ? QString() : source.value("JustConnect/LoginDomain").toString();
    selectedAuthName = method.isEmpty() ? QString() : source.value(DefaultSettings::SignInMethodName).toString();
    if (selectedAuthName.isEmpty() && DefaultSettings::matchesBuiltInServer(serverEditor->serverAddress())) {
        const auto &preset=DefaultSettings::builtInConnection();
        if (serverEditor->serverPort()==preset.value("JustConnect/ServerPort").toInt()
            && method==preset.value("JustConnect/AuthType").toString()
            && selectedAuthDomain==preset.value("JustConnect/LoginDomain").toString())
            selectedAuthName=preset.value(DefaultSettings::SignInMethodName).toString();
    }
    resetAuthChoices(selectedAuthName.isEmpty()?QString():method);
    int index=ui->authTypeComboBox->findData(method);
    if (index<0 && !method.isEmpty()) {
        index=ui->authTypeComboBox->count();
        ui->authTypeComboBox->addItem(defaultAuthLabel(method),method);
    }
    if (!selectedAuthName.isEmpty()) ui->authTypeComboBox->setItemText(index,selectedAuthName);
    if (!selectedAuthName.isEmpty() || !selectedAuthId.isEmpty() || !selectedAuthSubType.isEmpty() || !selectedAuthDomain.isEmpty())
        ui->authTypeComboBox->setItemData(index,QJsonObject{{"name",selectedAuthName},{"auth_id",selectedAuthId},
            {"sub_type",selectedAuthSubType},{"domain",selectedAuthDomain}},Qt::UserRole+1);
    ui->authTypeComboBox->setCurrentIndex(index);
    ui->countryCodeLineEdit->setText(source.value("JustConnect/PhoneCountryCode","86").toString());
    ui->phoneNumberLineEdit->setText(source.value("JustConnect/PhoneNumber").toString());
    ui->connectAfterStartCheckBox->setChecked(source.value("Common/ConnectAfterStart").toBool());
    ui->autoReconnectCheckBox->setChecked(source.value("Common/AutoReconnect").toBool());
    selectedAuthType=method;retranslate();

}

QVariantMap SettingWindow::signInChanges() const {
    auto changes=serverEditor->endpointValues();
    changes.insert("Credential/Username",draftValues.value("Credential/Username"));
    changes.insert("JustConnect/AuthType",ui->authTypeComboBox->currentData().toString());changes.insert("JustConnect/AuthID",selectedAuthId);
    changes.insert("JustConnect/AuthSubType",selectedAuthSubType);changes.insert("JustConnect/LoginDomain",selectedAuthDomain);
    changes.insert(DefaultSettings::SignInMethodName,selectedAuthName);
    changes.insert("JustConnect/PhoneCountryCode",ui->countryCodeLineEdit->text().trimmed());changes.insert("JustConnect/PhoneNumber",ui->phoneNumberLineEdit->text().trimmed());
    // A hidden account belongs only to the original server and sign-in method.
    if (changes.value("JustConnect/AuthType")=="psw")
        changes.insert("Credential/Username",ui->usernameLineEdit->text().trimmed());
    else if (!changes.value("Credential/Username").toString().isEmpty()
        && SavedConnectionService::load(changes).authenticationIdentity()!=SavedConnectionService::load(draftValues).authenticationIdentity())
        changes.insert("Credential/Username",QString());
    return changes;
}

QVariantMap SettingWindow::publicChanges() const {
    auto changes=draftValues;
    changes.insert(signInChanges());
    changes.insert(serverEditor->networkValues());
    changes.insert(DefaultSettings::RememberAuthentication,rememberAuthentication->isChecked());
    changes.insert("Common/ConnectAfterStart",ui->connectAfterStartCheckBox->isChecked());
    changes.insert("Common/AutoReconnect",ui->autoReconnectCheckBox->isChecked());
    return changes;
}

ConnectionOptions SettingWindow::currentOptions(const QVariantMap &changes) const {
    auto connectionOptions=SavedConnectionService::load(changes);
    connectionOptions.credentials.password=ui->passwordLineEdit->text();
    connectionOptions.credentials.totpSecret=ui->totpSecretLineEdit->text().trimmed();
    return connectionOptions;
}

void SettingWindow::clearDraftCredentials() {
    loadedCredentials={};
    ui->passwordLineEdit->setText({});ui->totpSecretLineEdit->setText({});
    credentialStatusText=nullptr;credentialStatus->clear();credentialStatus->hide();
    credentialLoadStatus=CredentialStatus::NotFound;
}
void SettingWindow::resetAuthChoices(const QString &namedType) {
    const QSignalBlocker blocker(ui->authTypeComboBox);
    ui->authTypeComboBox->clear();
    if (namedType.isEmpty()) {
        for (const auto &choice : DefaultAuthChoices)
            ui->authTypeComboBox->addItem(tr(choice.label), QString::fromLatin1(choice.type));
    } else {
        ui->authTypeComboBox->addItem(selectedAuthName,namedType);
    }
    ui->authTypeComboBox->setCurrentIndex(-1);
    ui->authTypeComboBox->setToolTip({});
}
void SettingWindow::updateMethodLabels() {
    auto *choices=ui->authTypeComboBox;
    QStringList labels;
    for (int i=0;i<choices->count();++i) {
        const auto method=choices->itemData(i,Qt::UserRole+1).toJsonObject();
        auto name=method["name"].toString().simplified();
        if (name.isEmpty()) name=defaultAuthLabel(choices->itemData(i).toString());
        labels.append(method["previousChoice"].toBool() ? tr("%1 (previous choice)").arg(name) : name);
    }
    for (int i=0;i<labels.size();++i) {
        auto name=labels.at(i);
        if (labels.count(name)>1) {
            const auto domain=choices->itemData(i,Qt::UserRole+1).toJsonObject()["domain"].toString().simplified();
            name=tr("%1 · %2 (%3)").arg(name,domain.isEmpty() ? defaultAuthLabel(choices->itemData(i).toString()) : domain,
                QString::number(i+1));
        }
        choices->setItemText(i,name);
        choices->setItemData(i,Qt::mightBeRichText(name) ? Qt::convertFromPlainText(name) : name,Qt::ToolTipRole);
    }
    choices->setToolTip(choices->currentData(Qt::ToolTipRole).toString());
}
void SettingWindow::updateAuthFields() {
    const bool sms=ui->authTypeComboBox->currentData()=="smsCheckCode";
    const bool password=ui->authTypeComboBox->currentData()=="psw";
    ui->credentialsForm->setRowVisible(ui->usernameLineEdit,password);
    ui->credentialsForm->setRowVisible(ui->passwordLineEdit,password);
    ui->credentialsForm->setRowVisible(ui->totpSecretLineEdit,password);
    clearCredentialButton->setVisible(password && !publishDraft);
    credentialStatus->setVisible(credentialStatusText || (credentialLoadStatus!=CredentialStatus::Success && credentialLoadStatus!=CredentialStatus::NotFound));
    ui->authForm->setRowVisible(ui->countryCodeLineEdit,sms);
    ui->authForm->setRowVisible(ui->phoneNumberLineEdit,sms);
    const auto options=SavedConnectionService::load(signInChanges());
    const bool sameAccount=options.authenticationIdentity()==credentialSource.connectionOptions.authenticationIdentity();
    clearCredentialButton->setEnabled(!loading && sameAccount);
    clearCredentialButton->setToolTip(sameAccount ? QString() : tr("Reopen the saved connection before clearing its credentials."));
    const auto &account=options.credentials.username;
    linkedAccount->setVisible(options.usesWebSignIn() && (!account.isEmpty() || rememberAuthentication->isChecked()));
    linkedAccount->setText(account.isEmpty()
        ? tr("The first saved web sign-in links this connection to that account.")
        : tr("Linked account · %1. Add a connection to use another account.").arg(PresentationHelpers::maskedAccount(account)));
}
int SettingWindow::focusError(Field field,int line) {
    const int selected=serverEditor->focusError(field,line);
    if (auto *widget=focusWidget()) ui->loginTab->ensureWidgetVisible(widget);
    return selected;
}
void SettingWindow::prepareToConnect(ConnectionError reason) {
    connectAfterSave=true;
    updateBusy();
    // The longer primary action can wrap the footer and shrink the scroll viewport.
    ui->buttonBox->layout()->activate();
    ui->dialogLayout->activate();
    if (reason==ConnectionError::LOCAL_PROXY_LISTEN) focusError(Field::SocksPort);
    if (reason==ConnectionError::LOCAL_HTTP_LISTEN) focusError(Field::HttpPort);
}
void SettingWindow::setProfileEditable(bool editable) {
    if (profileEditable == editable) return;
    profileEditable = editable;
    if (editable) updateBusy();
    else cancelQuery();
}
void SettingWindow::updateBusy() {
    const bool canEdit=profileEditable && !saving && !savePending;
    ui->loginTabContents->setEnabled(canEdit);
    ui->profileGroup->setEnabled(canEdit);
    profileHint->setVisible(!profileEditable);
    profileHint->setText(tr("Disconnect to edit this connection."));
    saveButton->setVisible(profileEditable);
    saveButton->setEnabled(canEdit && !querying);
    saveButton->setText(connectAfterSave ? tr("Save and connect") : tr("Save"));
    dismissButton->setText(profileEditable ? tr("Cancel") : tr("Close"));
    dismissButton->setEnabled(!publishDraft || !saving);
    serverEditor->setQueryActive(querying);
    ui->authTypeComboBox->setEnabled(canEdit && !querying);
}
void SettingWindow::cancelQuery() {
    ++queryGeneration;
    showQueryResults=false;
    queryStatusText=nullptr;
    queryStatus->hide();
    controllerSelection->cancel();
    ui->cancelAuthQueryButton->setEnabled(false);
    authQuery->stop();
    if (!authQuery->isActive()) finishQueryPresentation(false);
    else updateBusy();
}
void SettingWindow::queryMethods() {
    if (!profileEditable || isSaving() || querying) return;
    if (serverEditor->serverAddress().isEmpty()) {
        focusError(Field::Address);
        queryStatusText=QT_TR_NOOP("Enter the server address first.");
        queryStatus->setText(tr(queryStatusText));
        queryStatus->show();
        return;
    }
    const bool focused=ui->loadAuthQueryButton->hasFocus();
    querying=true;updateBusy();const auto generation=++queryGeneration;
    queryStatusText=nullptr;
    queryStatus->hide();
    queryProgressShown.start();
    ui->cancelAuthQueryButton->setEnabled(true);
    ui->authMethodRow->setCurrentWidget(ui->authQueryPage);
    if (focused) ui->cancelAuthQueryButton->setFocus();
    controllerSelection->choose([this,generation,connectionOptions=currentOptions(publicChanges())](std::optional<QString> address) mutable {
        if (closed || generation!=queryGeneration) return;
        if (address) connectionOptions.behavior.controllerAddress=*address;
        if (!address || !authQuery->start(connectionOptions)) {
            queryStatusText=QT_TR_NOOP("Query cancelled. Try again when ready.");
            queryStatus->setText(tr(queryStatusText));
            finishQueryPresentation();
        }
    });
}
void SettingWindow::finishQueryPresentation(bool letProgressSettle) {
    ui->cancelAuthQueryButton->setEnabled(false);
    if (letProgressSettle && queryProgressShown.isValid() && queryProgressShown.elapsed()<QueryProgressMinimumMs) {
        const int remaining=QueryProgressMinimumMs-queryProgressShown.elapsed();
        const auto generation=queryGeneration;
        QTimer::singleShot(qMax(0,remaining),this,[this,generation] {
            if (!closed && querying && generation==queryGeneration) finishQueryPresentation(false);
        });
        return;
    }
    querying=false;
    queryProgressShown.invalidate();
    ui->authMethodRow->setCurrentWidget(ui->authMethodPage);
    updateBusy();
    queryStatus->setVisible(queryStatusText);
    showQueriedMethods();
}
void SettingWindow::showQueriedMethods() {
    if (querying || !showQueryResults) return;
    showQueryResults=false;
    if (isActiveWindow() && ui->authTypeComboBox->isEnabled()) ui->authTypeComboBox->showPopup();
}
void SettingWindow::done(int result) {
    if (publishDraft && saving) return;
    cancelQuery();
    if (authQuery->isActive()) {
        setAttribute(Qt::WA_DeleteOnClose,false);
        connect(authQuery,&AuthMethodsQuery::settled,this,&QObject::deleteLater,Qt::SingleShotConnection);
    }
    QDialog::done(result);
}
void SettingWindow::readCredentials() {
    loading=true;clearCredentialButton->setEnabled(false);const auto generation=++loadGeneration;
    const auto source=credentialSource;
    credentials->load(source).then(this,[this,source,generation](const CredentialLoadResult &loaded) {
        if (closed || generation!=loadGeneration) return;
        loading=false;
        const bool requestedSave=savePending;
        savePending=false;
        updateBusy();
        if (!CredentialAccess::matches(source,settings)) {
            credentialStatusText=QT_TR_NOOP("The saved profile changed. Reopen the editor.");
            credentialStatus->setText(tr(credentialStatusText));updateAuthFields();
        } else {
            const bool sameAccount=SavedConnectionService::load(signInChanges()).authenticationIdentity()==source.connectionOptions.authenticationIdentity();
            credentialStatusText=sameAccount && loaded.result.sessionOnly ? QT_TR_NOOP("These login details are kept only until you quit.") : nullptr;
            credentialLoadStatus=sameAccount ? loaded.result.status : CredentialStatus::NotFound;
            credentialStatus->setText(credentialStatusText ? tr(credentialStatusText) : PresentationHelpers::credentialOperationMessage(credentialLoadStatus));
            updateAuthFields();
            if (sameAccount && loaded.result.succeeded() && source.connectionOptions.endpoint.authType=="psw") {
                const bool passwordUntouched=ui->passwordLineEdit->text()==loadedCredentials.password;
                const bool totpUntouched=ui->totpSecretLineEdit->text()==loadedCredentials.totpSecret;
                loadedCredentials=loaded.credentials;
                if (passwordUntouched) ui->passwordLineEdit->setText(loaded.credentials.password);
                if (totpUntouched) ui->totpSecretLineEdit->setText(loaded.credentials.totpSecret);
            }
        }
        if (requestedSave) saveSettings();
    });
}
void SettingWindow::clearCredentials() {
    if (closed || !clearCredentialButton->isEnabled() || clearCredentialButton->isHidden()) return;
    if (!CredentialAccess::matches(credentialSource,settings)) {
        PresentationHelpers::showMessage(this,tr("Connection changed"),tr("Reopen the editor before clearing credentials."),PromptDialog::Tone::Warning);return;
    }
    auto account=credentialSource.connectionOptions.credentials.username;
    if (account.isEmpty()) account=credentialSource.connectionOptions.endpoint.phone;
    if (account.isEmpty()) account=tr("the current connection");
    if (!PresentationHelpers::actionPrompt(this,tr("Clear saved credentials"),
        tr("Clear saved passwords and authenticator keys for %1? Other accounts are unaffected.").arg(account),tr("Clear"))) return;
    const auto source=credentialSource;++loadGeneration;saving=true;updateBusy();
    credentials->clear(source).then(this,[this](const CredentialResult &result) {
        if (closed) return;
        saving=false;updateBusy();
        if (!result.succeeded()) {PresentationHelpers::showMessage(this,tr("Could not clear credentials"),PresentationHelpers::credentialOperationMessage(result.status),PromptDialog::Tone::Warning);return;}
        if (ui->passwordLineEdit->text()==loadedCredentials.password) ui->passwordLineEdit->setText({});
        if (ui->totpSecretLineEdit->text()==loadedCredentials.totpSecret) ui->totpSecretLineEdit->setText({});
        loadedCredentials={};
        credentialStatusText=QT_TR_NOOP("Saved passwords and authenticator keys were cleared. Unsaved input is unchanged.");
        credentialStatus->setText(tr(credentialStatusText));
        updateAuthFields();
        credentialSource=CredentialAccess::source(settings,credentialSource.legacyCachePath);
    });
}
void SettingWindow::explainInvalidSettings(const ConnectionOptions &options)
{
    const auto warn=[this](const QString &message) {
        PresentationHelpers::showMessage(this,tr("Invalid connection"),message,PromptDialog::Tone::Warning);
    };
    // Only on failure, validate each group against the same core parser without credentials.
    ConnectionOptions probe;
    probe.endpoint.server=options.endpoint.server;
    probe.endpoint.port=options.endpoint.port;
    const auto invalid=[&] { return EmbeddedCoreEngine::validateConfiguration(probe)==ConnectionError::INVALID_CONFIGURATION; };
    if (invalid()) {
        focusError(Field::Address);
        return warn(tr("Enter a server name or IP address without a URL scheme, path or port."));
    }
    const auto reset=[this](const QString &message,const QVariantMap &defaults) {
        if (PresentationHelpers::actionPrompt(this,tr("Invalid saved setting"),message,tr("Reset in draft"),PromptDialog::Tone::Warning))
            draftValues.insert(defaults);
    };
    probe.keepAlive=options.keepAlive;
    if (invalid())
        return reset(tr("The traffic probe setting is invalid. Reset the probe to automatic and clear its target? Changes apply only after saving."),
            {{"JustConnect/KeepAliveMode",KeepAliveOptions{}.mode},{"JustConnect/KeepAliveURL",""}});
    probe.keepAlive={};
    probe.dns.secondary=options.dns.secondary;
    if (invalid())
        return reset(tr("The backup DNS address is invalid. Clear only this address? Changes apply only after saving."),{{"JustConnect/SecondaryDNS",""}});
    probe.dns.secondary.clear();
    probe.dns.localDnsServer=options.dns.localDnsServer;
    if (invalid())
        return reset(tr("The local DNS address is invalid. Clear only this address? Changes apply only after saving."),{{"JustConnect/LocalDNSServer",""}});
    probe.dns={};
    probe.dns.ttl=options.dns.ttl;
    if (invalid())
        return reset(tr("The DNS cache lifetime is invalid. Reset only the lifetime? Changes apply only after saving."),{{"JustConnect/DNSTTL",DnsOptions{}.ttl}});
    probe.dns={};
    probe.tls=options.tls;
    if (invalid()) {
        focusError(Field::ServerCA);
        return warn(tr("Enter the server CA in PEM format or leave it empty to use system trust."));
    }
    probe.tls={};
    const auto checkLines=[&](Field field,QString &value,const QString &text,const QString &message) {
        if (text.isEmpty()) return false;
        value=text;
        if (!invalid()) { value.clear(); return false; }
        // Prefixes catch duplicate names as well as malformed entries.
        int first=1,last=text.count('\n')+1;
        while (first<last) {
            const int mid=first+(last-first)/2;
            value=text.section('\n',0,mid-1);
            if (invalid()) last=mid;
            else first=mid+1;
        }
        warn(message.arg(focusError(field,first)));
        return true;
    };
    if (checkLines(Field::DomainDNS,probe.dns.domainDnsRules,options.dns.domainDnsRules,
        tr("Check line %1 in Per-domain DNS. Use a unique host name and an optional campus IPv4 DNS address."))) return;
    if (options.routingMode==RoutingMode::LocalProxy) {
        probe.routingMode=options.routingMode;
        probe.proxy.socksBind=options.proxy.socksBind;
        probe.proxy.httpBind=options.proxy.httpBind;
        if (invalid()) {
            const bool missing=probe.proxy.socksBind.isEmpty();
            focusError(missing ? Field::SocksPort : Field::HttpPort);
            return warn(missing ? tr("Choose a local SOCKS5 port to use Local proxy only.")
                                : tr("Choose different ports for SOCKS5 and HTTP, or turn off HTTP."));
        }
        if (checkLines(Field::ClashTargets,probe.proxy.additionalClashTargets,options.proxy.additionalClashTargets,
            tr("Check line %1 in Additional Clash destinations. Enter one IPv4 address and TCP port per line."))) return;
    }
    warn(tr("Check the sign-in method and the length of your connection settings. Nothing was saved."));
}

void SettingWindow::saveSettings() {
    if (closed || !profileEditable || saving || querying || savePending) return;
    if (loading) {
        // Merge the saved secrets before applying edits to either credential field.
        savePending=true;
        updateBusy();
        return;
    }
    if (!CredentialAccess::matches(credentialSource,settings) || credentialSource.publicValues!=DefaultSettings::publicValues(settings)) {
        PresentationHelpers::showMessage(this,tr("Connection changed"),tr("Reopen the editor before applying changes."),PromptDialog::Tone::Warning);return;
    }
    const auto changes=publicChanges();
    auto connectionOptions=currentOptions(changes);
    if (connectionOptions.authenticationIdentity()==credentialSource.connectionOptions.authenticationIdentity()) {
        if (connectionOptions.credentials.password.isEmpty()) connectionOptions.credentials.password=loadedCredentials.password;
        if (connectionOptions.credentials.totpSecret.isEmpty()) connectionOptions.credentials.totpSecret=loadedCredentials.totpSecret;
    }
    if (connectionOptions.endpoint.authType.isEmpty()) {
        PresentationHelpers::showMessage(this,tr("Choose a sign-in method"),tr("Choose a method from the list provided by your server."),PromptDialog::Tone::Warning);return;
    }
    const auto validation=EmbeddedCoreEngine::validateConfiguration(connectionOptions);
    if (validation==ConnectionError::INVALID_CONFIGURATION) return explainInvalidSettings(connectionOptions);
    if (validation!=ConnectionError::NONE)
        return PresentationHelpers::showMessage(this,tr("Core unavailable"),tr("Cannot validate the connection settings. Check the application installation."),PromptDialog::Tone::Warning);
    const bool edited=(!ui->passwordLineEdit->text().isEmpty() && ui->passwordLineEdit->text()!=loadedCredentials.password)
        || (!ui->totpSecretLineEdit->text().isEmpty() && ui->totpSecretLineEdit->text()!=loadedCredentials.totpSecret);
    if (publishDraft) {
        saveDraft(changes,connectionOptions,edited);
        return;
    }
    saving=true;updateBusy();const auto source=credentialSource;
    credentials->save(source,connectionOptions,edited,changes).then(this,[this,source,connectionOptions](const CredentialResult &result) {
        if (closed) return;
        saving=false;updateBusy();
        if (!result.succeeded()) {PresentationHelpers::showMessage(this,tr("Could not save connection"),PresentationHelpers::credentialOperationMessage(result.status),PromptDialog::Tone::Warning);return;}
        if (settings.fileName()!=source.path || settings.value(ConnectionCredentialVault::ScopeSetting)!=source.scope) return;
        credentialSource=CredentialAccess::source(settings,source.legacyCachePath);
        accept();if(connectAfterSave)emit connectRequested();
    });
}

void SettingWindow::saveDraft(const QVariantMap &changes,const ConnectionOptions &options,bool edited)
{
    const auto failure=[this] {
        PresentationHelpers::showMessage(this,tr("Could not save connection"),
            tr("Could not create the connection. Check file permissions and try again."),PromptDialog::Tone::Warning);
    };
    if (!SavedConnectionService::writePublic(settings,changes)) {failure();return;}
    credentialSource=CredentialAccess::source(settings,{});
    if (credentialSource.scope.isEmpty()) {failure();return;}
    const auto publish=[this] {
        if (!publishDraft()) return false;
        saving=false;
        accept();
        if (connectAfterSave) emit connectRequested();
        return true;
    };
    if (!edited) {
        if (!publish()) failure();
        return;
    }

    // The staged public identity lets a failed publication remove only this draft's credentials.
    saving=true;updateBusy();
    const auto source=credentialSource;
    credentials->save(source,options,true,{}).then(this,[this,source,failure,publish](const CredentialResult &result) {
        if (result.succeeded() && publish()) return;
        credentials->clear(source).then(this,[this,result,failure](const CredentialResult &cleanup) {
            saving=false;updateBusy();
            if (!cleanup.succeeded() || !result.succeeded())
                PresentationHelpers::showMessage(this,tr("Could not save connection"),
                    PresentationHelpers::credentialOperationMessage(cleanup.succeeded()?result.status:cleanup.status),PromptDialog::Tone::Warning);
            else failure();
        });
    });
}
