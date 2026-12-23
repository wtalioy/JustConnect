#pragma once
#include "application/coreengine.h"
#include <QObject>
#include <QPointer>
#include <QList>
#include <optional>
class ConnectionSession;
class NetworkPolicySession;
class SystemProxySession;

class ConnectionDiagnostics final : public QObject
{
    Q_OBJECT
  public:
    ConnectionDiagnostics(CoreEngine *core, ConnectionSession *connection, NetworkPolicySession *policy,
                          SystemProxySession *proxy, QObject *parent = nullptr);
    static QString environment();
    QString report() const;
    bool usesLocalProxy() const;
    bool localProxyReady() const;
    struct Field {
        QString label, value, code;
        bool operator==(const Field &other) const {
            return label == other.label && value == other.value && code == other.code;
        }
    };
    QList<Field> maintenance() const;
    QList<Field> fields(bool forSharing = false) const;
    bool routeAvailable() const;
    bool routePending() const { return routeStatus == CoreEngine::RequestStatus::Pending; }
    void describeRoute(const QString &host, const QString &protocol, quint16 port);
    void clearRoute();
    QString routeMessage() const;
    QList<Field> routeFields() const;
  signals:
    void changed();

  private:
    QPointer<CoreEngine> engine;
    QPointer<ConnectionSession> connection;
    QPointer<NetworkPolicySession> policy;
    QPointer<SystemProxySession> proxy;
    QString generation, mode;
    QString progress, warning, firstFailure, latestFailure;
    QJsonObject confirmedModel;
    QJsonObject route;
    quint64 routeRequest = 0;
    std::optional<CoreEngine::RequestStatus> routeStatus;
    std::optional<bool> systemDnsRule;
    bool exitKnown = false, clashActive = false, tun = false;
};
