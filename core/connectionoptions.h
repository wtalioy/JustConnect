#pragma once
#include <QString>
#include <QJsonArray>
#include <QMetaType>
#include "core/authenticationcache.h"

struct ConnectionCredentials { QString username, password, totpSecret; };
struct ConnectionEndpoint {
    QString authType, loginDomain, phone, server, authId, authSubType;
    int port = 0;
};
struct DnsOptions {
    QString secondary;
    int ttl = 3600;
    bool disableRemoteDns = false;
    QString localDnsServer;
    QString domainDnsRules;
};
struct ProxyOptions { QString socksBind, httpBind, additionalClashTargets; };
enum class RoutingMode { Automatic, LocalProxy };
struct KeepAliveOptions { QString mode = "auto", url; };
struct ConnectionBehavior { QString bindInterface; QString controllerAddress; bool autoDetectInterface = false; bool rememberAuthentication = false; };
struct TlsOptions { bool verify = true; QString caPem; bool allowUnverifiedNodes = false; };
struct ConnectionOptions {
    TlsOptions tls;
    ConnectionCredentials credentials;
    ConnectionEndpoint endpoint;
    DnsOptions dns;
    ProxyOptions proxy;
    RoutingMode routingMode = RoutingMode::Automatic;
    KeepAliveOptions keepAlive;
    ConnectionBehavior behavior;
    AuthenticationCache authenticationCache;
    bool usesWebSignIn() const {
        return endpoint.authType=="cas" || endpoint.authType=="httpsOauth2";
    }
    bool matchesCacheAccount(const QString &account) const {
        return !account.isEmpty() && (!usesWebSignIn() || credentials.username==account);
    }
    QJsonArray authenticationIdentity() const {
        return {endpoint.server.toLower(),endpoint.port,endpoint.authType,endpoint.loginDomain,
            endpoint.authId,endpoint.authSubType,endpoint.phone,credentials.username};
    }

};

Q_DECLARE_METATYPE(TlsOptions)
