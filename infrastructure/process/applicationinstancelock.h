#ifndef APPLICATIONINSTANCELOCK_H
#define APPLICATIONINSTANCELOCK_H

#include <QLockFile>
#include <QLocalServer>
#include <functional>

class ApplicationInstanceLock
{
public:
    explicit ApplicationInstanceLock(int waitMs=0);
    QLockFile::LockError error() const;
    bool listenForActivation(QObject *receiver, const std::function<void()> &activate);
    bool requestActivation() const;

private:
    QLockFile lock;
    QLocalServer server;
};

#endif // APPLICATIONINSTANCELOCK_H
