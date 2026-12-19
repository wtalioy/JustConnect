#pragma once
#include <QObject>
#include <QFileSystemWatcher>
#include <QSocketNotifier>
#include <QTimer>

// Normally event driven. A failed kernel or file watch falls back to periodic observation.
class LinuxNetworkMonitor final : public QObject
{
    Q_OBJECT
public:
    // monitorFd is a test seam: a connected datagram socket stands in for the
    // netlink route socket. Pass -1 to open the real one. resolverPaths is a
    // test seam too: empty watches the real resolver locations.
    explicit LinuxNetworkMonitor(int monitorFd, QObject *parent = nullptr,
        const QStringList &resolverPaths = {});
    ~LinuxNetworkMonitor() override;

signals:
    void networkChanged();

private:
    void fallback(const char *stage, int error);
    void closeSocket();
    void drain();
    void schedule();
    void rearmResolverWatch();

    QSocketNotifier notifier{QSocketNotifier::Read};
    QTimer coalesce;
    QFileSystemWatcher files;
    QStringList watchPaths;
};
