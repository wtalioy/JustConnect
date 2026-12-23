#include "connectionsession.h"
#include <QDebug>

namespace {
const char *errorName(ConnectionError error)
{
    switch (error) {
    case ConnectionError::NONE: return "success";
    case ConnectionError::INVALID_CONFIGURATION: return "invalid_configuration";
    case ConnectionError::CORE_UNAVAILABLE: return "core_unavailable";
    case ConnectionError::AUTHENTICATION_CHANGED: return "authentication_changed";
    case ConnectionError::AUTHENTICATION_UNSUPPORTED: return "authentication_unsupported";
    case ConnectionError::CREDENTIALS_REQUIRED: return "credentials_required";
    case ConnectionError::SESSION_INVALID: return "session_invalid";
    case ConnectionError::PERMISSION_DENIED: return "permission_denied";
    case ConnectionError::TLS_TRUST: return "tls_trust";
    case ConnectionError::TLS_PROTOCOL: return "tls_protocol";
    case ConnectionError::NETWORK_FAILED: return "network_failed";
    case ConnectionError::TIMED_OUT: return "timed_out";
    case ConnectionError::CLIENT_FAILED: return "client_failed";
    case ConnectionError::BACKGROUND_HELPER_UNAVAILABLE: return "background_helper_unavailable";
    case ConnectionError::LOCAL_PROXY_LISTEN: return "local_proxy_listen";
    case ConnectionError::LOCAL_HTTP_LISTEN: return "local_http_listen";
    case ConnectionError::OTHER: return "other";
    }
    return "unknown";
}
}

ConnectionSession::ConnectionSession(CoreEngine *coreEngine, QObject *parent, NetworkAccess *network)
    : QObject(parent),
      coreEngine(coreEngine), network(network)
{
    coreEngine->setParent(this);
    if (network) {
        network->setParent(this);
        connect(network, &NetworkAccess::prepared, this, [this](const QUuid &id, PlatformOperationResult result) {
            if (id != attempt || state() != ConnectionState::Starting || networkRestore != NetworkRestoreState::Idle
                || currentPhase != ConnectionPhase::NetworkRecovering || coreActive) return;
            if (!result.succeeded()) { networkFailure("prepare", result); stop(); }
            else startEngine();
        });
        connect(network, &NetworkAccess::ready, this, [this](const QUuid &id, PlatformOperationResult result) {
            if (id != attempt || state() != ConnectionState::Starting || currentPhase != ConnectionPhase::NetworkPreparing) return;
            if (!result.succeeded()) { networkFailure("activate", result); stop(); }
            else becameReady(ConnectionPhase::CampusReady);
        });
        connect(network, &NetworkAccess::quiesced, this, [this](const QUuid &id) {
            if (id != attempt || networkRestore != NetworkRestoreState::Pending) return;
            qInfo().noquote() << trace("network.quiesced");
            stopCore();
        });
        connect(network, &NetworkAccess::stopped, this, [this](const QUuid &id, PlatformOperationResult result) {
            if (id != attempt || networkRestore != NetworkRestoreState::Pending) return;
            networkRestore = result.succeeded() ? NetworkRestoreState::Idle : NetworkRestoreState::Failed;
            if (!result.succeeded()) {
                recoveryWarning.stop();
                recoveryError = QString::fromLatin1(result.statusName());
                networkFailure("restore", result);
                // A lost helper cannot keep the core's last device reference alive indefinitely.
                if (networkLost) stopCore();
                emit progressChanged();
                return;
            }
            networkStopped = true;
            qInfo().noquote() << trace("network.restored");
            if (coreActive) stopCore();
            else handleCoreFinished();
        });
        connect(network, &NetworkAccess::restartRequired, this, [this](const QUuid &id, const QString &detail) {
            if (id != attempt || networkStopped || networkLost || !sessionState.interruptForReconnect()) return;
            networkLost = true;
            stableTimer.stop();
            clearAuthentication();
            emit diagnostic(detail);
            emit stateChanged(sessionState.state());
            stopNetwork();
        });
        connect(network, &NetworkAccess::lost, this, [this](const QUuid &id, PlatformOperationResult result) {
            if (id != attempt || !isActive() || networkStopped || networkLost) return;
            networkLost = true;
            networkFailure("lost", result);
            stop();
        });
    }
    recoveryWarning.setSingleShot(true);
    connect(&recoveryWarning, &QTimer::timeout, this, [this] {
        recoveryWarning.start(30000);
        qWarning().noquote() << trace("disconnect.wait");
    });
    reconnectTimer.setSingleShot(true);
    stableTimer.setSingleShot(true);
    stableTimer.setInterval(60000);
    connect(&stableTimer, &QTimer::timeout, this, [this] { sessionState.connectionStable(); });
    connect(coreEngine, &CoreEngine::diagnostic, this, [this](const QString &code) {
        if (coreActive) emit diagnostic(code);
    });
    connect(coreEngine, &CoreEngine::observation, this, [this](const QString &stage,const QString &result,const QDateTime &observedAt) {
        // The adapter delivers generation-checked events in ABI order; wall time can move backwards.
        if ((state()!=ConnectionState::Starting && state()!=ConnectionState::Running) || !observedAt.isValid()) return;
        observations[stage]={result,observedAt};
        const auto previousPhase = currentPhase;
        if (stage=="library" && state()==ConnectionState::Starting) currentPhase=ConnectionPhase::Starting;
        else if (stage=="authentication" && result=="required") currentPhase=ConnectionPhase::ReauthenticationRequired;
        else if (state()==ConnectionState::Starting && currentPhase != ConnectionPhase::NetworkPreparing) {
            if (stage=="restore") currentPhase=result=="succeeded" ? ConnectionPhase::AuthenticationSucceeded : ConnectionPhase::Restoring;
            else if (stage=="authentication") currentPhase=result=="succeeded" ? ConnectionPhase::AuthenticationSucceeded : ConnectionPhase::Authenticating;
        }
        if (currentPhase == ConnectionPhase::AuthenticationSucceeded && previousPhase != currentPhase)
            emit diagnostic(stage=="restore" ? "sign_in_restored" : "sign_in_confirmed");
        if (currentPhase != previousPhase)
            emit progressChanged();
        else if (stage == "renewal" || stage == "traffic" || stage == "nodes" || stage == "tunnel")
            emit observationsChanged();
    });
    connect(coreEngine,&CoreEngine::authenticationCacheUpdated,this,[this](const AuthenticationCache &cache) {
        if (!currentOptions.behavior.rememberAuthentication
            || (state()!=ConnectionState::Starting && state()!=ConnectionState::Running)) return;
        currentOptions.authenticationCache=cache;
        emit authenticationCacheUpdated(cache);
    });
    connect(coreEngine,&CoreEngine::authenticationCacheInvalidated,this,[this] {
        if (!currentOptions.behavior.rememberAuthentication
            || (state()!=ConnectionState::Starting && state()!=ConnectionState::Running)) return;
        currentOptions.authenticationCache={};
        emit authenticationCacheInvalidated();
    });
    connect(coreEngine, &CoreEngine::authenticationRequired, this, [this](const QJsonObject &request) {
        if (!coreActive || state() != ConnectionState::Starting || !reportStarting(ConnectionPhase::Authenticating)) return;
        sessionState.authenticationRequested();
        pendingAuthentication = request;
        responseAction.clear();
        const auto kind = request["challenge"].toObject()["kind"].toString();
        emit diagnostic(kind=="cas" || kind=="oauth2" ? "sign_in_page_requested" : "verification_requested");
        emit authenticationRequired(request, serverUrl(),currentOptions.tls);
    });
    connect(coreEngine, &CoreEngine::responseRejected, this, [this] {
        responseAction.clear();
        if (!pendingAuthentication.isEmpty() && sessionState.state() == ConnectionState::Starting)
            emit authenticationRequired(pendingAuthentication, serverUrl(),currentOptions.tls);
    });
    connect(coreEngine, &CoreEngine::responseAccepted, this, [this] {
        if (state()!=ConnectionState::Starting || responseAction.isEmpty()) return;
        if (responseAction == "cancel") {
            emit diagnostic("sign_in_cancelled");
            stop();
        } else {
            const auto kind = pendingAuthentication["challenge"].toObject()["kind"].toString();
            emit diagnostic(kind=="cas" || kind=="oauth2" ? "sign_in_result_submitted" : "verification_submitted");
            clearAuthentication();
        }
    });
    connect(coreEngine, &CoreEngine::connectionEstablished, this, [this] {
        if (!coreActive || state() != ConnectionState::Starting || currentPhase == ConnectionPhase::NetworkPreparing) return;
        clearAuthentication();
        if (!networkStopped) {
            if (reportStarting(ConnectionPhase::NetworkPreparing)) this->network->activate(attempt, currentOptions);
        } else becameReady(ConnectionPhase::TransportReady);
    });
    connect(coreEngine, &CoreEngine::finished, this, [this](ConnectionError error) {
        if (!coreActive || !sessionState.isActive()) return;
        coreActive = false;
        waitingCoreStop = false;
        if (error == ConnectionError::NONE) qInfo().noquote() << trace("core.finished");
        else qWarning().noquote() << trace("core.failed") << "error=" + QString::fromLatin1(errorName(error));
        stableTimer.stop();
        clearAuthentication();
        if (error==ConnectionError::SESSION_INVALID) currentPhase=ConnectionPhase::ReauthenticationRequired;
        sessionState.recordError(error);
        if (networkStopped) handleCoreFinished();
        else if (networkRestore != NetworkRestoreState::Failed) stopNetwork();
        else emit progressChanged();
    });
    connect(&reconnectTimer, &QTimer::timeout, this, [this]()
    {
        if (sessionState.state() != ConnectionState::Reconnecting)
        {
            return;
        }
        sessionState.beginReconnect();
        startCore();
    });
}

void ConnectionSession::selectProfile(RoutingMode mode)
{
    if (isActive()) return;
    sessionState = {};
    attempt = {};
    currentOptions = {};
    currentOptions.routingMode = mode;
    currentPhase = ConnectionPhase::Initializing;
    clearHistory();
    emit stateChanged(state());
}

void ConnectionSession::clearHistory()
{
    observations.clear();
    primaryFailure = {};
    emit historyCleared();
}

bool ConnectionSession::start(const ConnectionOptions &connectionOptions, const ReconnectPolicy &policy)
{
    if (blocked || !sessionState.requestStart(policy))
    {
        return false;
    }

    currentOptions = connectionOptions;
    if (!currentOptions.behavior.rememberAuthentication) currentOptions.authenticationCache={};
    startCore();
    return true;
}

void ConnectionSession::blockNewConnections()
{
    blocked=true;
    reconnectTimer.stop();
    stableTimer.stop();
    sessionState.cancelReconnect();
}

void ConnectionSession::stop()
{
    stableTimer.stop();
    clearAuthentication();
    const ConnectionState previousState = sessionState.state();
    const bool engineNeedsStop = sessionState.requestStop();
    if (previousState == ConnectionState::Reconnecting)
    {
        reconnectTimer.stop();
        emit stateChanged(sessionState.state());
        emit finished(sessionState.error());
        return;
    }

    if (engineNeedsStop) emit stateChanged(sessionState.state());
    if (state() != ConnectionState::Stopping || (waitingCoreStop && networkRestore != NetworkRestoreState::Failed)) return;
    if (!networkStopped) stopNetwork();
    else if (coreActive) stopCore();
    else handleCoreFinished();
}

void ConnectionSession::forgetAuthenticationCache()
{
    currentOptions.authenticationCache={};
    currentOptions.behavior.rememberAuthentication=false;
}

void ConnectionSession::submitResponse(const QJsonObject &response)
{
    if (pendingAuthentication.isEmpty() || !responseAction.isEmpty()
        || response["generation"] != pendingAuthentication["generation"]
        || response["request_id"] != pendingAuthentication["request_id"]
        || sessionState.state() != ConnectionState::Starting) return;
    responseAction = response["action"].toString();
    coreEngine->respond(response);
}

ConnectionOptions ConnectionSession::localProxyExportOptions() const
{
    ConnectionOptions options;
    if (localProxyReady()) {
        options.routingMode=currentOptions.routingMode;
        options.endpoint.server=currentOptions.endpoint.server;
        options.endpoint.loginDomain=currentOptions.endpoint.loginDomain;
    }
    return options;
}

QUrl ConnectionSession::serverUrl() const
{
    QUrl url;
    url.setScheme("https");
    url.setHost(currentOptions.endpoint.server);
    url.setPort(currentOptions.endpoint.port);
    return url;
}

ConnectionState ConnectionSession::state() const
{
    return sessionState.state();
}

bool ConnectionSession::isActive() const
{
    return sessionState.isActive();
}

void ConnectionSession::startCore()
{
    const auto id = QUuid::createUuid();
    attempt = id;
    const bool prepareNetwork = network && !usesLocalProxy();
    networkStopped = true;
    networkRestore = NetworkRestoreState::Idle;
    networkLost = waitingCoreStop = false;
    currentPhase = prepareNetwork ? ConnectionPhase::NetworkRecovering : ConnectionPhase::Initializing;
    clearAuthentication();
    qInfo().noquote() << trace("start") << (usesLocalProxy() ? "mode=local_proxy" : "mode=automatic")
                      << "retry=" + QString::number(reconnectAttempt());
    clearHistory();
    if (id != attempt || state() != ConnectionState::Starting) return;
    emit stateChanged(state());
    if (id != attempt || state() != ConnectionState::Starting) return;
    if (!prepareNetwork) { startEngine(); return; }
    if (!reportStarting(ConnectionPhase::NetworkRecovering)) return;
    networkStopped = false;
    network->prepare(id);
}

bool ConnectionSession::reportStarting(ConnectionPhase phase)
{
    // A direct signal handler can stop this attempt and even start another one.
    const auto id = attempt;
    currentPhase = phase;
    emit progressChanged();
    return id == attempt && state() == ConnectionState::Starting;
}

void ConnectionSession::startEngine()
{
    if (!reportStarting(ConnectionPhase::Initializing)) return;
    qInfo().noquote() << trace("core.start");
    coreActive = true;
    if (!coreEngine->start(currentOptions) && coreActive) {
        qWarning().noquote() << trace("core.start_rejected");
        coreActive = false;
        sessionState.recordError(ConnectionError::OTHER);
        if (!networkStopped) stopNetwork();
        else handleCoreFinished();
    }
}

void ConnectionSession::becameReady(ConnectionPhase phase)
{
    qInfo().noquote() << trace("ready");
    currentPhase = phase;
    sessionState.connectionEstablished();
    stableTimer.start();
    emit stateChanged(sessionState.state());
}

QString ConnectionSession::trace(const QString &event) const
{
    QString line = "connection=" + attempt.toString(QUuid::WithoutBraces).left(8) + " event=" + event;
    if (recoveryTime.isValid()) line += " " + recoveryDiagnostic();
    return line;
}

QString ConnectionSession::recoveryDiagnostic() const
{
    if (!recoveryTime.isValid()) return {};
    const auto networkStep = networkRecoveryFailed() ? "retry_required." + recoveryError
        : networkStopped ? QStringLiteral("released") : network->recoveryStep();
    QString coreStep = waitingCoreStop ? "stopping" : coreActive ? "active" : "stopped";
    if (waitingCoreStop) {
        const auto step = coreEngine->stopStep();
        if (!step.isEmpty()) coreStep += " core_step=" + step;
    }
    return "network=" + networkStep + " core=" + coreStep
        + " elapsed_ms=" + QString::number(recoveryTime.elapsed());
}

void ConnectionSession::beginRecovery()
{
    if (recoveryWarning.isActive() || networkRecoveryFailed()) return;
    recoveryTime.start();
    recoveryWarning.start(3000);
}

void ConnectionSession::stopNetwork()
{
    if (networkRestore == NetworkRestoreState::Pending) return;
    networkRestore = NetworkRestoreState::Pending;
    beginRecovery();
    qInfo().noquote() << trace(recoveryError.isEmpty() ? "network.restore" : "network.retry");
    recoveryError.clear();
    currentPhase = ConnectionPhase::NetworkRestoring;
    // Pause the owner's observation before UI observers can start browser restoration.
    network->stop(attempt);
    emit progressChanged();
}

void ConnectionSession::stopCore()
{
    if (!coreActive || waitingCoreStop) return;
    waitingCoreStop = true;
    beginRecovery();
    qInfo().noquote() << trace("core.stop");
    coreEngine->stop();
}

QString ConnectionSession::dnsConflictSource() const
{
    using Source=PlatformOperationResult::DnsConflict;
    switch (primaryFailure.dnsConflict) {
    case Source::GlobalSearch: return tr("Windows global DNS search list");
    case Source::ActiveAdapter: return tr("DNS search suffix on an active adapter");
    case Source::UnknownAdapter: return tr("DNS search suffix on an adapter with unknown status");
    case Source::None: return {};
    }
    return {};
}

void ConnectionSession::networkFailure(const char *operation, const PlatformOperationResult &result)
{
    qWarning().noquote() << trace(QStringLiteral("network.") + operation)
                         << "status=" + QString::fromLatin1(result.statusName())
                         << (result.mayHaveChanged ? "changes_possible=true" : "changes_possible=false");
    // User-requested teardown failures remain retryable; confirmed recovery resolves that error.
    if (sessionState.wantsConnection() && result.status != PlatformOperationResult::Status::Cancelled)
    {
        // Only the failure that becomes the primary error carries its detail into the dialog.
        if (sessionState.error() == ConnectionError::NONE)
            primaryFailure = result;
        sessionState.recordError(result.offerBackgroundSettings ? ConnectionError::BACKGROUND_HELPER_UNAVAILABLE
            : result.status == PlatformOperationResult::Status::PermissionDenied
            ? ConnectionError::PERMISSION_DENIED : ConnectionError::OTHER);
    }
    emit diagnostic(result.detail);
}

void ConnectionSession::handleCoreFinished()
{
    recoveryWarning.stop();
    qInfo().noquote() << trace("released");
    recoveryTime.invalidate();
    stableTimer.stop();
    // Both releases are confirmed here; real core/recovery errors keep their priority.
    if (networkLost && sessionState.wantsConnection()) sessionState.recordError(ConnectionError::NETWORK_FAILED);
    if (sessionState.error() == ConnectionError::SESSION_INVALID) currentPhase = ConnectionPhase::ReauthenticationRequired;
    if (sessionState.engineFinished() == SessionFinishAction::Reconnect)
    {
        emit stateChanged(sessionState.state());
        emit reconnectScheduled(sessionState.reconnectDelayMs());
        reconnectTimer.start(sessionState.reconnectDelayMs());
        return;
    }

    emit stateChanged(sessionState.state());
    emit finished(sessionState.error());
}

void ConnectionSession::clearAuthentication()
{
    pendingAuthentication = {};
    responseAction.clear();
}
