#pragma once
#include "application/coreengine.h"
#include <QObject>
#include <QPointer>
#include <QList>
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
    bool localProxyActive() const;
    ProxyOptions localEndpoints() const;
    struct Field {
        QString label, value, code;
        bool operator==(const Field &other) const {
            return label == other.label && value == other.value && code == other.code;
        }
    };
    QList<Field> fields(bool forSharing = false) const;
  signals:
    void changed();

  private:
    QPointer<ConnectionSession> connection;
    QPointer<NetworkPolicySession> policy;
    QPointer<SystemProxySession> proxy;
    QString generation, mode;
    QString progress, warning, firstFailure, latestFailure;
    QJsonObject confirmedModel;
    bool exitKnown = false, clashActive = false, tun = false;
};
