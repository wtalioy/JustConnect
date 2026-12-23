#pragma once
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QUrl>

namespace BrowserOrigin {
inline bool same(const QUrl &a,const QUrl &b) {
    const auto port=[](const QUrl &url){return url.port(url.scheme()=="https"?443:80);};
    return a.scheme()==b.scheme() && a.host().compare(b.host(),Qt::CaseInsensitive)==0 && port(a)==port(b);
}
inline bool sameEndpoint(const QUrl &a,const QUrl &b) {
    return same(a,b) && a.path(QUrl::FullyEncoded)==b.path(QUrl::FullyEncoded);
}
inline bool escapesCertificateScope(const QUrl &url,const QUrl &gateway) {
    return url.host().compare(gateway.host(),Qt::CaseInsensitive)==0 && !same(url,gateway);
}
// Both WebKit backends cache certificate exceptions per host, across ports.
inline QByteArray webKitScopeRules(const QUrl &callback) {
    const auto hostname = callback.host().contains(':') ? "[" + callback.host() + "]"
        : QString::fromLatin1(QUrl::toAce(callback.host()));
    const auto hostPattern = QRegularExpression::escape(hostname);
    const auto prefix = "^" + callback.scheme() + "://([^/]*@)?" + hostPattern;
    const int defaultPort = callback.scheme() == "https" ? 443 : 80;
    const int port = callback.port(defaultPort);
    // Content filters exclude regex alternation; canonical HTTP URLs include the path slash.
    const auto allowed = prefix + (port == defaultPort ? "(:" + QString::number(port) + ")?"
        : ":" + QString::number(port)) + "/";
    const QJsonArray rules{
        QJsonObject{{"trigger", QJsonObject{{"url-filter", "^https?://([^/]*@)?" + hostPattern + "[:/]"}}},
            {"action", QJsonObject{{"type", "block"}}}},
        QJsonObject{{"trigger", QJsonObject{{"url-filter", allowed}}},
            {"action", QJsonObject{{"type", "ignore-previous-rules"}}}}
    };
    return QJsonDocument(rules).toJson(QJsonDocument::Compact);
}
}
