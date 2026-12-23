#pragma once

#include "application/connectionsession.h"
#include "application/systemproxysession.h"
#include <QTimer>

class NetworkPolicySession;

// One lifecycle owns the browser handoff and native campus capture.
class CoexistenceNetworkAccess final : public NetworkAccess
{
    Q_OBJECT
public:
    CoexistenceNetworkAccess(NetworkAccess *native, CoreEngine *core, NetworkPolicySession *policy,
                             SystemProxySession *proxy, QObject *parent = nullptr);
    void prepare(const QUuid &attempt) override;
    void activate(const QUuid &attempt, const ConnectionOptions &connectionOptions) override;
    void stop(const QUuid &attempt) override;
    QString recoveryStep() const override;
    std::optional<bool> hasDnsRule(const QString &name) const override {
        if (stage!=Stage::Ready || !nativeEngaged) return {};
        return native->hasDnsRule(name);
    }
    void systemProxyChanged();
signals:
    void proxyObservationRequired(bool enabled);
private:
    enum class Stage { Idle, Recovering, Preparing, Prepared, Activating, Synchronizing, Ready, Stopping, StopFailed };
    enum class Pending { None, Inspect, Resources, Update, Snapshot, Enable, Clear };
    void drive();
    void inspectFinished(const SystemProxyCheck &check);
    void proxyFinished(const PlatformOperationResult &result);
    void finishCycle();
    void fail(const PlatformOperationResult &result);
    void failObservation(const PlatformOperationResult &result);
    void driveStop();
    NetworkAccess *native;
    CoreEngine *core;
    NetworkPolicySession *policy;
    SystemProxySession *proxy;
    QUuid attempt;
    QString generation;
    Stage stage = Stage::Idle;
    Pending pending = Pending::None;
    SystemProxyCheck observed;
    SystemProxyConfig frontend;
    QTimer scheduled;
    bool dirty = true, refreshRequested = false, nativeStopping = false, nativeEngaged = false, listenersKnown = false;
};
