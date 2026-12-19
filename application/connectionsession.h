#ifndef CONNECTIONSESSION_H
#define CONNECTIONSESSION_H

#include <QObject>
#include <QElapsedTimer>
#include <QTimer>
#include <QUrl>
#include <QMap>
#include <QDateTime>
#include <QUuid>
#include <optional>
#include "application/platformoperationresult.h"

#include "application/coreengine.h"
#include "core/connectionoptions.h"
#include "core/connectionsessionstate.h"

struct SessionObservation { QString result; QDateTime observedAt; };
enum class ConnectionPhase { Initializing, Starting, Authenticating, AuthenticationSucceeded, Restoring, ReauthenticationRequired, TransportReady, NetworkRecovering, NetworkPreparing, NetworkRestoring, CampusReady };

// The backend confirms recovery before startup and retains responsibility until final release.
class NetworkAccess : public QObject
{
    Q_OBJECT
public:
    using QObject::QObject;
    virtual void prepare(const QUuid &attempt) = 0;
    virtual void activate(const QUuid &attempt, const ConnectionOptions &connectionOptions) = 0;
    virtual void stop(const QUuid &attempt) = 0;
    // Only fixed operation names may enter the shareable diagnostics.
    virtual QString recoveryStep() const { return QStringLiteral("restore"); }
    // Only confirmed, dedicated system DNS rules. An absent rule does not imply how an app resolves a name.
    virtual std::optional<bool> hasDnsRule(const QString &) const { return {}; }
signals:
    void prepared(const QUuid &attempt, PlatformOperationResult result);
    void ready(const QUuid &attempt, PlatformOperationResult result);
    // Captures and DNS are withdrawn; the core may stop before the backend releases its device.
    void quiesced(const QUuid &attempt);
    void stopped(const QUuid &attempt, PlatformOperationResult result);
    void lost(const QUuid &attempt, PlatformOperationResult result);
    void restartRequired(const QUuid &attempt, const QString &detail);
};

class ConnectionSession : public QObject
{
Q_OBJECT

public:
    explicit ConnectionSession(CoreEngine *coreEngine, QObject *parent = nullptr, NetworkAccess *network = nullptr);

    bool start(const ConnectionOptions &connectionOptions, const ReconnectPolicy &policy);
    void selectProfile(RoutingMode mode);
    void stop();
    void blockNewConnections();
    void submitResponse(const QJsonObject &response);
    void forgetAuthenticationCache();

    ConnectionState state() const;
    ConnectionError error() const { return sessionState.error(); }
    bool signInRejected() const { return observation("authentication").result=="failed"; }
    bool signInUnconfirmed() const { return observation("authentication").result=="running"; }
    ConnectionPhase phase() const { return currentPhase; }
    SessionObservation observation(const QString &stage) const { return observations.value(stage); }
    bool isActive() const;
    bool networkRecoveryFailed() const { return networkRestore == NetworkRestoreState::Failed; }
    QString recoveryDiagnostic() const;
    bool usesLocalProxy() const { return currentOptions.routingMode == RoutingMode::LocalProxy; }
    bool localProxyReady() const { return usesLocalProxy() && state()==ConnectionState::Running && currentPhase==ConnectionPhase::TransportReady; }
    int reconnectAttempt() const { return sessionState.reconnectAttempt(); }
    ProxyOptions proxyOptions() const { return currentOptions.proxy; }
    QUuid currentAttempt() const { return attempt; }
    ConnectionOptions localProxyExportOptions() const;
    KeepAliveOptions keepAliveOptions() const { return currentOptions.keepAlive; }
    // Detail of the platform failure that produced the primary error, for the error dialog.
    QString platformFailureDetail() const { return primaryFailure.detail; }
    QString dnsConflictSource() const;
    std::optional<bool> hasDnsRule(const QString &name) const {
        if (!network || state()!=ConnectionState::Running || usesLocalProxy()) return {};
        return network->hasDnsRule(name);
    }

signals:
    void historyCleared();
    void stateChanged(ConnectionState state);
    void diagnostic(const QString &code);
    void progressChanged();
    void observationsChanged();
    void authenticationCacheUpdated(const AuthenticationCache &cache);
    void authenticationCacheInvalidated();
    void authenticationRequired(const QJsonObject &request, const QUrl &callbackServer,const TlsOptions &tls);
    void reconnectScheduled(int delayMs);
    void finished(ConnectionError error);

private:
    void clearHistory();
    void startCore();
    bool reportStarting(ConnectionPhase phase);
    void startEngine();
    void stopNetwork();
    void stopCore();
    QString trace(const QString &event) const;
    void beginRecovery();
    void becameReady(ConnectionPhase phase);
    void networkFailure(const char *operation, const PlatformOperationResult &result);
    void handleCoreFinished();
    QUrl serverUrl() const;
    void clearAuthentication();

    CoreEngine *coreEngine;
    NetworkAccess *network;
    QUuid attempt;
    enum class NetworkRestoreState { Idle, Pending, Failed };
    NetworkRestoreState networkRestore = NetworkRestoreState::Idle;
    bool coreActive = false, networkStopped = true, waitingCoreStop = false, networkLost = false;
    QTimer reconnectTimer;
    QTimer stableTimer;
    QTimer recoveryWarning;
    QElapsedTimer recoveryTime;
    QString recoveryError;
    ConnectionSessionState sessionState;
    ConnectionOptions currentOptions;
    ConnectionPhase currentPhase = ConnectionPhase::Initializing;
    QMap<QString,SessionObservation> observations;
    QJsonObject pendingAuthentication;
    QString responseAction;
    PlatformOperationResult primaryFailure;
    bool blocked = false;
};

#endif // CONNECTIONSESSION_H
