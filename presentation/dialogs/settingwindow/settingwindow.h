#pragma once
#include <QDialog>
#include <QElapsedTimer>
#include <QSettings>
#include <functional>
#include "core/connectionerror.h"
#include "infrastructure/settings/credentialaccess.h"
#include "presentation/widgets/serversettingswidget.h"
class QLabel;
class QCheckBox;
class QPushButton;
class CoreEngine;
class AuthMethodsQuery;
class ControllerSelectionCoordinator;
namespace Ui { class SettingWindow; }

class SettingWindow : public QDialog {
    Q_OBJECT
public:
    using DraftPublisher=std::function<bool()>;
    SettingWindow(QWidget *parent,CredentialAccess *credentials,const CredentialSource &source,
        CoreEngine *queryEngine=nullptr,DraftPublisher publishDraft={});
    void setProfileEditable(bool editable);
    void prepareToConnect(ConnectionError reason=ConnectionError::NONE);
    ~SettingWindow() override;
    bool isSaving() const {return saving || savePending;}
signals:
    void connectRequested();
protected:
    void changeEvent(QEvent *event) override;
    void showEvent(QShowEvent *event) override;
    void done(int result) override;
private:
    void retranslate();
    void updateAuthFields();
    void updateMethodLabels();
    void resetAuthChoices(const QString &namedType={});
    void loadSettings(const QSettings &source);
    bool confirmImport(const QSettings &draft,int ignored);
    void readCredentials();
    void clearCredentials();
    void updateBusy();
    void clearDraftCredentials();
    void saveSettings();
    using Field=ServerSettingsWidget::Field;
    int focusError(Field field,int line=0);
    void explainInvalidSettings(const ConnectionOptions &options);
    void saveDraft(const QVariantMap &changes,const ConnectionOptions &options,bool edited);
    void queryMethods();
    void cancelQuery();
    void finishQueryPresentation(bool letProgressSettle=true);
    void showQueriedMethods();
    QVariantMap signInChanges() const;
    QVariantMap publicChanges() const;
    ConnectionOptions currentOptions(const QVariantMap &changes) const;
    Ui::SettingWindow *ui;
    DraftPublisher publishDraft;
    QSettings settings;
    CredentialAccess *credentials;
    CredentialSource credentialSource;
    ConnectionCredentials loadedCredentials;
    QLabel *credentialStatus,*linkedAccount;
    const char *credentialStatusText=nullptr;
    CredentialStatus credentialLoadStatus=CredentialStatus::NotFound;
    QPushButton *clearCredentialButton,*saveButton,*dismissButton;
    QCheckBox *rememberAuthentication;
    bool loading=false,saving=false,closed=false,profileEditable=true,querying=false,connectAfterSave=false;
    bool savePending=false;
    bool opened=false;
    quint64 loadGeneration=0;
    ServerSettingsWidget *serverEditor;
    QString selectedAuthId, selectedAuthSubType, selectedAuthDomain, selectedAuthType, selectedAuthName;
    QVariantMap draftValues;
    AuthMethodsQuery *authQuery;
    ControllerSelectionCoordinator *controllerSelection;
    QLabel *queryStatus,*profileHint;
    const char *queryStatusText=nullptr;
    quint64 queryGeneration=0;
    QElapsedTimer queryProgressShown;
    bool showQueryResults=false;
};
