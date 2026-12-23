#include "applicationinstancelock.h"

#include <QCryptographicHash>
#include <QDir>
#include <QLocalSocket>
#include <QStandardPaths>

namespace
{
QString instanceLockPath()
{
    const auto path = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    if (path.isEmpty()) return {};

    const QDir directory(path);
    return directory.mkpath(".") ? directory.filePath("instance.lock") : QString{};
}

QString activationName(const QLockFile &lock)
{
    // Keep the socket name short even when the profile path is long.
    const auto id = QCryptographicHash::hash(lock.fileName().toUtf8(), QCryptographicHash::Sha256).toHex();
    return "jc-show-" + QString::fromLatin1(id.first(24));
}
}

ApplicationInstanceLock::ApplicationInstanceLock(int waitMs) : lock(instanceLockPath())
{
    if (lock.fileName().isEmpty()) return;
    lock.setStaleLockTime(0);
    lock.tryLock(waitMs);
}

QLockFile::LockError ApplicationInstanceLock::error() const
{
    return lock.fileName().isEmpty() ? QLockFile::PermissionError : lock.error();
}

bool ApplicationInstanceLock::listenForActivation(QObject *receiver, const std::function<void()> &activate)
{
    if (!lock.isLocked() || server.isListening()) return false;
    const auto name = activationName(lock);
    server.setSocketOptions(QLocalServer::UserAccessOption);
    // Only the lock holder may reclaim an endpoint left by an interrupted run.
    QLocalServer::removeServer(name);
    if (!server.listen(name)) return false;
    QObject::connect(&server, &QLocalServer::newConnection, receiver, [this, activate] {
        // Connecting is the entire request. Never forward arguments or profile data.
        if (auto *peer = server.nextPendingConnection()) {
            peer->disconnectFromServer();
            peer->deleteLater();
            activate();
        }
    });
    return true;
}

bool ApplicationInstanceLock::requestActivation() const
{
    if (error() != QLockFile::LockFailedError) return false;
    QLocalSocket socket;
    socket.connectToServer(activationName(lock));
    return socket.waitForConnected(500);
}
