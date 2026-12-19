#pragma once
#include <QElapsedTimer>
#include <QEventLoop>
#include <QNetworkAccessManager>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QTimer>
#include <iostream>

static QPair<bool, QByteArray> browserGet(QNetworkAccessManager &browser, const QString &url, const QByteArray &host = {})
{
    QNetworkRequest request{QUrl(url)};
    request.setTransferTimeout(5000);
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    // Check each exit on a fresh TCP flow after switching TUN or proxy settings.
    browser.clearConnectionCache();
    request.setRawHeader("Connection", "close");
    if (!host.isEmpty()) request.setRawHeader("Host", host);

    QElapsedTimer elapsed;
    elapsed.start();
    QEventLoop loop;
    auto *reply = browser.get(request);
    bool sent = false;
    QObject::connect(reply, &QNetworkReply::requestSent, &loop, [&] { sent = true; });
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    QTimer::singleShot(10000, &loop, &QEventLoop::quit);
    if (!reply->isFinished()) loop.exec();
    const auto code = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    const bool ok = reply->isFinished() && reply->error() == QNetworkReply::NoError && code >= 200 && code < 400;
    if (!ok) std::cerr << "CHECK: HTTP proxy=" << (browser.proxy().type() == QNetworkProxy::HttpProxy)
        << " sent=" << sent << " status=" << code << " error=" << int(reply->error())
        << " elapsed_ms=" << elapsed.elapsed() << " " << reply->errorString().toStdString() << '\n';
    check(reply->isFinished(), "complete actual browser request");
    const auto body = reply->isOpen() ? reply->readAll() : QByteArray{};
    reply->deleteLater();
    return {ok, body};
}
