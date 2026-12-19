#include "connectionuicontroller.h"
#include "application/networkpolicysession.h"
#include "authenticationcachecoordinator.h"
#include "controllerselectioncoordinator.h"
#include "presentation/presentationhelpers.h"
#include "presentation/widgets/applicationpreferenceswidget.h"

#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QDebug>
#if defined(Q_OS_MACOS)
#include "infrastructure/networkhelper/macos/helperregistration.h"
#endif
#include <QPushButton>
#include <QSettings>
#include <QWidget>
#include <QUrl>
#include <QtConcurrent>

#include <utility>

#include "application/applicationlogger.h"
#include "application/connectionsession.h"
#include "application/applicationshutdown.h"
#include "application/authmethodsquery.h"
#include "application/systemproxysession.h"
#include "application/savedconnectionservice.h"
#include "application/settingsmigrator.h"
#include "application/defaultsettings.h"
#include "infrastructure/coreengine/embeddedcoreengine.h"
#include "infrastructure/process/running.h"
#include "presentation/coordinators/authdialogcoordinator.h"

using PresentationHelpers::PromptDialog;

ConnectionUiController::ConnectionUiController(
    QWidget *parentWidget,
    QPushButton *connectButton,
    QAction *trayConnectAction,
    ConnectionSession *connectionSession,
    SystemProxySession *systemProxySession,
    NetworkPolicySession *networkPolicy,
    AuthDialogCoordinator *authenticationDialogs,
    ApplicationLogger *applicationLogger,
    CredentialAccess *credentials,
    SettingsProvider settingsProvider,
    CredentialSourceProvider credentialSourceProvider,
    NotificationHandler notificationHandler,
    QObject *parent,
    OfficialClientProbe officialClientProbe
)
    : QObject(parent),
      parentWidget(parentWidget),
      connectButton(connectButton),
      trayConnectAction(trayConnectAction),
      connectionSession(connectionSession),
      networkPolicy(networkPolicy),
      authenticationDialogs(authenticationDialogs),
      settingsProvider(std::move(settingsProvider)),credentials(credentials),credentialSourceProvider(std::move(credentialSourceProvider)),
      notificationHandler(std::move(notificationHandler)),
      officialClientProbe(officialClientProbe?std::move(officialClientProbe):[] {return isProcessRunning(QStringLiteral("aTrustAgent"));})
{
    refreshActions();

    connect(connectionSession, &ConnectionSession::diagnostic, this,
        [this,applicationLogger](const QString &code) {
            applicationLogger->appendCoreOutput(code);
            if (code == "browser_proxy_changed_externally")
                this->notificationHandler(tr("Browser proxy changed"),tr("New proxy settings were detected. JustConnect will preserve them."),QSystemTrayIcon::Information);
        });
    authenticationCache=new AuthenticationCacheCoordinator(connectionSession,credentials,this->credentialSourceProvider,this);
    controllerSelection=new ControllerSelectionCoordinator(parentWidget,this);
    shutdown=new ApplicationShutdown(connectionSession,systemProxySession, [this]() -> QString {
        if (this->credentials->isBusy()) return QStringLiteral("credentials");
        if (authenticationCache->isBinding()) return QStringLiteral("authentication_cache");
        if (controllerSelection->isReading()) return QStringLiteral("controller_selection");
        if (this->networkPolicy && this->networkPolicy->isBusy()) return QStringLiteral("network_policy");
        for (auto *query:this->parentWidget->findChildren<AuthMethodsQuery *>())
            if (query->isActive()) return QStringLiteral("authentication_methods");
        for (auto *preferences : this->parentWidget->findChildren<ApplicationPreferencesWidget *>())
            if (preferences->isSavingStartup()) return QStringLiteral("startup_preferences");
        return {};
    },this);
    connect(shutdown,&ApplicationShutdown::ready,this,&ConnectionUiController::readyToQuit);
    connect(shutdown,&ApplicationShutdown::failed,this,&ConnectionUiController::quitFailed);
    connect(authenticationCache,&AuthenticationCacheCoordinator::warning,this,[this](const QString &message) {
        this->notificationHandler(tr("Authentication cache was not saved"),message,QSystemTrayIcon::Warning);
    });
    connect(authenticationCache,&AuthenticationCacheCoordinator::forgotten,this,[this] { cacheCredentialsRequired=false; });
    connect(authenticationDialogs,&AuthDialogCoordinator::loginSubmitted,this,&ConnectionUiController::submitLogin);
    connect(authenticationDialogs,&AuthDialogCoordinator::phoneNumberSubmitted,this,&ConnectionUiController::submitPhone);
    connect(authenticationDialogs,&AuthDialogCoordinator::credentialInputCancelled,this,&ConnectionUiController::cancelPendingCredentials);
    connect(
        connectionSession,
        &ConnectionSession::reconnectScheduled,
        this,
        [this](int delayMs) {
            qInfo().noquote() << tr("Reconnect %1/%2 in %3 seconds")
                .arg(this->connectionSession->reconnectAttempt()).arg(ConnectionSessionState::MaxReconnectAttempts).arg(delayMs / 1000.0);
        }
    );
    connect(
        connectionSession,
        &ConnectionSession::finished,
        this,
        [this](ConnectionError error)
        {
            qInfo().noquote() << tr("VPN disconnected");
            if (quitting) return;
            if (error==ConnectionError::CREDENTIALS_REQUIRED && cacheCredentialsRequired && authenticationCache->source()
                && sourceStillCurrent(*authenticationCache->source()) && CredentialAccess::matches(*authenticationCache->source(),*settings())) {
                cacheCredentialsRequired=false;
                promptSource=this->credentialSourceProvider();
                refreshActions();
                this->authenticationDialogs->requestLogin(promptSource->connectionOptions.credentials.username,{});
                return;
            }
            promptCredentials={};cacheCredentialsRequired=false;
            refreshActions();
            if (error==ConnectionError::NONE) return;
            const bool interrupted=this->connectionSession->state()==ConnectionState::Interrupted;
            if (interrupted || !this->parentWidget->isVisible()) {
                const auto notice=!this->connectionSession->dnsConflictSource().isEmpty()
                    ? tr("Automatic routing stopped due to a DNS conflict. Network recovery is complete.")
                    : interrupted ? tr("VPN disconnected unexpectedly") : tr("Connection failed");
                if (interrupted) {
                    this->notificationHandler("VPN",notice,QSystemTrayIcon::Warning);
                    return;
                }
                emit backgroundFailure(notice);
            }
            showConnectionError(error);
        }
    );
    connect(connectionSession,&ConnectionSession::stateChanged,this,[this] { refreshActions(); });
    connect(connectionSession,&ConnectionSession::progressChanged,this,[this] { refreshActions(); });
    connect(
        connectButton,
        &QPushButton::clicked,
        this,
        &ConnectionUiController::toggleCampusAccess
    );
    connect(trayConnectAction,&QAction::triggered,this,&ConnectionUiController::toggleCampusAccess);

}

void ConnectionUiController::refreshActions()
{
    const auto action=connectionSession->networkRecoveryFailed()?tr("Retry recovery")
        : connectionSession->state()==ConnectionState::Stopping?tr("Disconnecting…")
        : connectionSession->state()==ConnectionState::Starting || connectionSession->state()==ConnectionState::Reconnecting?tr("Cancel")
        : connectionSession->isActive()?tr("Disconnect")
        : credentialsPending?tr("Cancel"):tr("Connect");
    connectButton->setText(action);trayConnectAction->setText(action);
    const bool enabled=!quitting && (connectionSession->state()!=ConnectionState::Stopping || connectionSession->networkRecoveryFailed());
    connectButton->setEnabled(enabled);trayConnectAction->setEnabled(enabled);
}

QSettings *ConnectionUiController::settings() const
{
    return settingsProvider();
}

bool ConnectionUiController::sourceStillCurrent(const CredentialSource &source) const
{
    return settings()->fileName()==source.path
        && SavedConnectionService::load(*settings()).authenticationIdentity()==source.connectionOptions.authenticationIdentity();
}

bool ConnectionUiController::isConfigurationSaving() const
{
    return credentials->isSaving(settings()->fileName())
        || authenticationCache->isBindingFor(settings()->fileName());
}

void ConnectionUiController::cancelPendingCredentials()
{
    ++credentialGeneration;credentialsPending=false;promptSource.reset();promptCredentials={};
    controllerSelection->cancel();
    authenticationDialogs->closeCredentialPrompts();
    if (!connectionSession->isActive()) {refreshActions();}
}
void ConnectionUiController::toggleCampusAccess()
{
    if (quitting) return;
    if (connectionSession->isActive()) {cancelPendingCredentials();connectionSession->stop();return;}
    if (credentialsPending) {cancelPendingCredentials();return;}
    enableCampusAccess();
}
void ConnectionUiController::enableCampusAccess()
{
    if (quitting || connectionSession->isActive() || credentialsPending) return;
    if (auto *modal=QApplication::activeModalWidget()) {modal->raise();modal->activateWindow();return;}
    if (isConfigurationSaving()) {PresentationHelpers::showMessage(parentWidget,tr("Saving connection"),tr("Wait for the save before connecting."));return;}
    cancelPendingCredentials();
    const auto connectionOptions=SavedConnectionService::load(*settings());
    if (settings()->value("Common/NeedsConfiguration",false).toBool() || connectionOptions.endpoint.server.isEmpty() || connectionOptions.endpoint.authType.isEmpty()) {
        emit configurationRequested();return;
    }
    const auto source=credentialSourceProvider();const auto generation=credentialGeneration;
    if (!SettingsMigrator::readableFile(source.path)) {
        PresentationHelpers::showMessage(parentWidget,tr("Connection unavailable"),tr("The current connection settings could not be read. Check the file permissions and contents, then reopen the connection."),PromptDialog::Tone::Warning);return;
    }
    credentialsPending=true;refreshActions();
    // The vendor's three desktop clients use aTrustAgent; this is advisory, never ownership or authentication evidence.
    QtConcurrent::run(officialClientProbe).then(this,[this,generation](std::optional<bool> running) {
        if(quitting || generation!=credentialGeneration)return;
        if(!running){qWarning()<<"Cannot inspect the official aTrust core process.";return;}
        if(*running)notificationHandler(tr("aTrust background agent detected"),
            tr("If aTrust is connected, disconnect it first to avoid routing or DNS conflicts."),QSystemTrayIcon::Warning);
    });
    credentials->load(source).then(this,[this,source,generation](const CredentialLoadResult &loaded) {
        if (generation!=credentialGeneration) return;
        if (!sourceStillCurrent(source) || (loaded.result.succeeded() && !CredentialAccess::matches(source,*settings()))) {cancelPendingCredentials();return;}
        if (!loaded.result.succeeded() && loaded.result.status!=CredentialStatus::NotFound) {
            PresentationHelpers::showMessage(parentWidget,tr("Saved credentials unavailable"),PresentationHelpers::credentialOperationMessage(loaded.result.status)+tr("\nYou can sign in manually for this connection."),PromptDialog::Tone::Warning);
        }
        if (generation!=credentialGeneration) return;
        const auto current=credentialSourceProvider();
        if (current.path!=source.path || current.connectionOptions.authenticationIdentity()!=source.connectionOptions.authenticationIdentity()
            || (loaded.result.succeeded() && current.scope!=source.scope)) {
            cancelPendingCredentials();
            return;
        }
        auto connectionOptions=current.connectionOptions;
        if (loaded.result.succeeded()) connectionOptions.credentials=loaded.credentials;
        if (connectionOptions.behavior.rememberAuthentication && !current.scope.isEmpty()) loadAuthenticationCache(current,connectionOptions,generation);
        else {
            credentialsPending=false;
            refreshActions();
            requestConnection(current,connectionOptions,credentials->authenticationCacheRevision(current));
        }
    });
}
void ConnectionUiController::loadAuthenticationCache(const CredentialSource &source,ConnectionOptions connectionOptions,quint64 generation)
{
    credentials->loadAuthenticationCache(source).then(this,[this,source,connectionOptions,generation](const AuthenticationCacheLoadResult &loaded) mutable {
        if (generation!=credentialGeneration) return;
        if (!sourceStillCurrent(source) || !CredentialAccess::matches(source,*settings())
            || source.publicValues!=DefaultSettings::publicValues(*settings())
            || loaded.revision!=credentials->authenticationCacheRevision(source)) {cancelPendingCredentials();return;}
        credentialsPending=false;
        if (loaded.result.succeeded()) connectionOptions.authenticationCache=loaded.cache;
        else if (loaded.result.status!=CredentialStatus::NotFound)
            qWarning() << "Saved authentication unavailable:" << int(loaded.result.status) << "native:" << loaded.result.nativeCode;
        refreshActions();
        requestConnection(source,connectionOptions,loaded.revision);
    });
}
void ConnectionUiController::requestConnection(const CredentialSource &source,ConnectionOptions connectionOptions,quint64 revision)
{
    if (connectionOptions.endpoint.authType=="smsCheckCode" && connectionOptions.endpoint.phone.isEmpty()) {
        promptSource=source;promptCredentials=connectionOptions.credentials;
        auto country=settings()->value("JustConnect/PhoneCountryCode","86").toString().trimmed();
        if (country.isEmpty()) country="86";
        authenticationDialogs->requestPhoneNumber(country,settings()->value("JustConnect/PhoneNumber").toString());return;
    }
    if (connectionOptions.endpoint.authType=="psw" && (connectionOptions.credentials.username.isEmpty()
        || (connectionOptions.credentials.password.isEmpty() && connectionOptions.authenticationCache.data.isEmpty()))) {
        promptSource=source;promptCredentials=connectionOptions.credentials;
        authenticationDialogs->requestLogin(connectionOptions.credentials.username,connectionOptions.credentials.password);return;
    }
    startConnection(connectionOptions,source,revision);
}
void ConnectionUiController::submitLogin(const QString &username,const QString &password,bool save)
{
    if (!promptSource || !sourceStillCurrent(*promptSource)) return;
    const auto source=*promptSource;auto connectionOptions=SavedConnectionService::load(*settings());
    const auto totp=username.trimmed()==source.connectionOptions.credentials.username && CredentialAccess::matches(source,*settings())
        ? promptCredentials.totpSecret : QString();
    connectionOptions.credentials={username.trimmed(),password,totp};promptSource.reset();promptCredentials={};
    submitManual(source,connectionOptions,save,{{"Credential/Username",connectionOptions.credentials.username}},
        !connectionOptions.credentials.password.isEmpty() || !connectionOptions.credentials.totpSecret.isEmpty());
}
void ConnectionUiController::submitPhone(const QString &country,const QString &phone,bool save)
{
    if (!promptSource || !sourceStillCurrent(*promptSource)) return;
    const auto source=*promptSource;auto connectionOptions=SavedConnectionService::load(*settings());
    connectionOptions.endpoint.phone=country+"-"+phone;promptSource.reset();promptCredentials={};
    submitManual(source,connectionOptions,save,{{"JustConnect/PhoneCountryCode",country},{"JustConnect/PhoneNumber",phone}},false);
}
void ConnectionUiController::submitManual(const CredentialSource &source,const ConnectionOptions &connectionOptions,bool save,const QVariantMap &changes,bool updateCredentials)
{
    const auto validation=EmbeddedCoreEngine::validateConfiguration(connectionOptions);
    if (validation!=ConnectionError::NONE) {showConnectionError(validation);return;}
    if (!save) {const auto current=credentialSourceProvider();startConnection(connectionOptions,current,credentials->authenticationCacheRevision(current));return;}
    const auto generation=++credentialGeneration;
    credentialsPending=true;refreshActions();
    credentials->save(source,connectionOptions,updateCredentials,changes).then(this,[this,source,connectionOptions,generation](const CredentialResult &result) {
        if (generation!=credentialGeneration) return;
        credentialsPending=false;
        const bool sameFile=settings()->fileName()==source.path;
        if (!sameFile) {cancelPendingCredentials();return;}
        if (!result.succeeded()) PresentationHelpers::showMessage(parentWidget,tr("Login details were not saved"),PresentationHelpers::credentialOperationMessage(result.status)+tr("\nYou can sign in manually for this connection."),PromptDialog::Tone::Warning);
        if (generation!=credentialGeneration) return;
        const auto current=SavedConnectionService::load(*settings());
        const auto expected=result.succeeded() ? connectionOptions.authenticationIdentity() : source.connectionOptions.authenticationIdentity();
        if (current.authenticationIdentity()!=expected) {cancelPendingCredentials();return;}
        const auto currentSource=credentialSourceProvider();
        startConnection(connectionOptions,currentSource,credentials->authenticationCacheRevision(currentSource));
    });
}

void ConnectionUiController::startConnection(ConnectionOptions connectionOptions,const CredentialSource &source,quint64 revision)
{
    const auto generation=credentialGeneration;
    credentialsPending=true;refreshActions();
    controllerSelection->choose([this,connectionOptions=std::move(connectionOptions),source,revision,generation](std::optional<QString> address) mutable {
        if (generation!=credentialGeneration || quitting) return;
        credentialsPending=false;
        if (!address || !sourceStillCurrent(source)) { cancelPendingCredentials();return; }
        connectionOptions.behavior.controllerAddress=*address;
        promptSource.reset();promptCredentials=connectionOptions.credentials;
        connectionOptions=authenticationCache->prepare(std::move(connectionOptions),source,revision);
        cacheCredentialsRequired=connectionOptions.endpoint.authType=="psw" && connectionOptions.credentials.password.isEmpty() && !connectionOptions.authenticationCache.data.isEmpty();
        const ReconnectPolicy reconnectPolicy{
            settings()->value("Common/AutoReconnect", false).toBool(),
            qBound(1, settings()->value("Common/ReconnectTime", 1).toInt(), ConnectionSessionState::MaxReconnectDelayMs / 1000) * 1000
        };
        if (!connectionSession->start(connectionOptions, reconnectPolicy)
            || !connectionSession->isActive())
        {
            return;
        }

        refreshActions();

    });
}

void ConnectionUiController::clearAuthenticationCache()
{
    if (quitting) return;
    const auto source=credentialSourceProvider();
    if (isConfigurationSaving()) {
        PresentationHelpers::showMessage(parentWidget,tr("Saving connection"),tr("Wait for the save before clearing authentication caches."));return;
    }
    if (ConnectionCredentialVault::authenticationCacheKey(source.scope,source.connectionOptions).isEmpty()) {
        PresentationHelpers::showMessage(parentWidget,tr("Authentication cache"),tr("This connection has no saved sign-in cache."));return;
    }
    const auto &options=source.connectionOptions;
    const auto account=options.endpoint.authType=="smsCheckCode" && !options.endpoint.phone.isEmpty() ? options.endpoint.phone : options.credentials.username;
    const auto message=options.usesWebSignIn()
        ? tr("Clear the saved sign-in for %1 on %2?\nThe account stays linked. To use another account, add a connection.")
            .arg(PresentationHelpers::maskedAccount(account),options.endpoint.server)
        : tr("Clear the saved sign-in for %1 on %2?\nYou may need to sign in again. Passwords, TOTP and other accounts are kept.")
            .arg(account,options.endpoint.server);
    if (!PresentationHelpers::actionPrompt(parentWidget,tr("Clear authentication cache"),message,tr("Clear"))) return;
    if (credentialsPending) cancelPendingCredentials();
    authenticationCache->clear(source).then(this,[this](const CredentialResult &result) {
        if (!result.succeeded()) PresentationHelpers::showMessage(parentWidget,tr("Authentication cache cleanup incomplete"),PresentationHelpers::credentialOperationMessage(result.status),PromptDialog::Tone::Warning);
    });
}

void ConnectionUiController::prepareForQuit()
{
    if (!quitting) {
        quitting=true;
        if (networkPolicy) networkPolicy->clear();
        cancelPendingCredentials();
        for (auto *query:parentWidget->findChildren<AuthMethodsQuery *>()) query->stop();
        authenticationDialogs->closeAuthentication();
        authenticationDialogs->closeCredentialPrompts();
        connectButton->setEnabled(false);
        trayConnectAction->setEnabled(false);
    }
    shutdown->request();
}

void ConnectionUiController::showConnectionError(ConnectionError error)
{
    QString message;
    switch (error)
    {
    case ConnectionError::BACKGROUND_HELPER_UNAVAILABLE: {
#if defined(Q_OS_MACOS)
        if (PresentationHelpers::actionPrompt(parentWidget,tr("Background access required"),
            tr("Allow JustConnect under Login Items & Extensions, then connect again."),
            tr("Open System Settings"),PresentationHelpers::PromptDialog::Tone::Information)) openMacBackgroundApprovalSettings();
        return;
#else
        message=tr("Check that JustConnect is allowed to run in the background, then connect again.");
        break;
#endif
    }
    case ConnectionError::PERMISSION_DENIED:
        message=tr("Network permission was denied. Check interface access or authorization, then retry.");
        break;
    case ConnectionError::SESSION_INVALID:
        message=tr("The server ended the session. Select Connect to sign in again.");
        break;
    case ConnectionError::CREDENTIALS_REQUIRED:
        message=tr("Authentication expired or could not be restored. Enter your credentials and retry.");
        break;
    case ConnectionError::AUTHENTICATION_UNSUPPORTED:
        message=tr("The next sign-in step is not supported. Ask your administrator to confirm the authentication policy.");
        break;
    case ConnectionError::AUTHENTICATION_CHANGED:
        message = tr("In connection settings, choose “Load” next to Sign-in method and select a method from the server.");
        break;
    case ConnectionError::TLS_TRUST:
        message=tr("The certificate is not trusted or does not match the server. Check the address, system time and campus CA.");
        break;
    case ConnectionError::TLS_PROTOCOL:
        message=tr("TLS negotiation failed. Check the server port and TLS compatibility.");
        break;
    case ConnectionError::NETWORK_FAILED:
        message=tr("The network connection failed. Check DNS, connectivity and the server address.");
        break;
    case ConnectionError::LOCAL_PROXY_LISTEN:
    case ConnectionError::LOCAL_HTTP_LISTEN: {
        const auto proxy=connectionSession->proxyOptions();
        const bool http=error==ConnectionError::LOCAL_HTTP_LISTEN;
        const QString port=(http ? proxy.httpBind : proxy.socksBind).section(':',-1);
        if (PresentationHelpers::actionPrompt(parentWidget,tr("Local proxy unavailable"),
            tr("Could not open %1 port %2. Close the app using it or choose another port.").arg(http ? "HTTP" : "SOCKS5",port),
            tr("Edit ports"),PromptDialog::Tone::Warning))
            emit configurationRequested(error);
        return;
    }
    case ConnectionError::TIMED_OUT:
        message=connectionSession->signInUnconfirmed()
            ? tr("Sign-in timed out before the gateway confirmed it. Check Details for the last completed step and try again.")
            : tr("The connection or sign-in timed out. Please retry.");
        break;
    case ConnectionError::CLIENT_FAILED:
        if (connectionSession->signInRejected())
            message = tr("The gateway did not accept this sign-in step. Check the selected method and try again. If the official client also fails, contact campus IT.");
        else if (connectionSession->signInUnconfirmed())
            message = tr("Sign-in could not be confirmed. Check Details for the last step. If the official client also fails, try again later or contact campus IT.");
        else message = tr("Connection failed. Check your network and server settings.");
        break;
    case ConnectionError::CORE_UNAVAILABLE:
        message = tr("The core library is unavailable. Check that the package is complete and its ABI matches.");
        break;
    case ConnectionError::INVALID_CONFIGURATION:
        if (PresentationHelpers::actionPrompt(parentWidget,tr("Invalid connection"),
            tr("Some connection settings are invalid. Open the editor and choose Save to locate the problem."),
            tr("Edit connection"),PromptDialog::Tone::Warning))
            emit configurationRequested();
        return;
    case ConnectionError::OTHER:
        if (const auto source=connectionSession->dnsConflictSource(); !source.isEmpty()) {
            if (PresentationHelpers::actionPrompt(parentWidget,tr("Automatic routing stopped"),
                tr("Sign-in succeeded, but a Windows DNS search suffix overlaps campus DNS.\nSource: %1\nNetwork recovery is complete. Choose “Local proxy only” in connection settings to keep your current DNS.").arg(source),
                tr("Edit connection"),PromptDialog::Tone::Warning))
                emit configurationRequested();
            return;
        }
        message = tr("Unexpected error. Open Details and review the diagnostic summary before sharing it.");
        break;
    case ConnectionError::NONE:
        return;
    }
    // Platform failures carry a concrete cause (helper output, remedy steps); show it alongside the guidance.
    if (error == ConnectionError::OTHER || error == ConnectionError::PERMISSION_DENIED
        || error == ConnectionError::BACKGROUND_HELPER_UNAVAILABLE)
    {
        const QString detail=connectionSession->platformFailureDetail();
        if (!detail.isEmpty()) message+="\n"+detail;
    }
    PresentationHelpers::showMessage(parentWidget, tr("Error"), message,PromptDialog::Tone::Critical);
}
