#include "infrastructure/networkhelper/linux/networkhelperclient.h"
#include "infrastructure/networkhelper/linux/networkhelperavailability.h"
#include <QJsonDocument>
#include <QRandomGenerator>
#include <QSocketNotifier>
#include <QStandardPaths>
#include <qendian.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <cerrno>
#include <cstring>

namespace {
QByteArray abstractSocketName()
{
    // Private per-launch abstract namespace address; only the pkexec-authorized
    // helper learns it, and both sides verify SO_PEERCRED.
    const auto random = QRandomGenerator::system()->generate64();
    return QStringLiteral("justconnect-helper-%1").arg(random, 16, 16, QChar('0')).toUtf8();
}

void closeFd(int &fd)
{
    if (fd >= 0) ::close(fd);
    fd = -1;
}

bool writeAll(int fd, const QByteArray &frame)
{
    qint64 offset = 0;
    while (offset < frame.size()) {
        const auto written = ::send(fd, frame.constData() + offset, size_t(frame.size() - offset), MSG_NOSIGNAL);
        if (written < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (written == 0) { errno = EPIPE; return false; }
        offset += written;
    }
    return true;
}
}

LinuxNetworkHelperClient::LinuxNetworkHelperClient(QObject *parent, Launcher launcher_, int authorizedUid_)
    : QObject(parent), launcher(std::move(launcher_)), authorizedUid(authorizedUid_)
{
    connect(&process, &QProcess::finished, this, [this](int exitCode, QProcess::ExitStatus status) {
        const auto output = process.readAllStandardError().trimmed();
        const auto code = (status == QProcess::NormalExit ? QStringLiteral("exit=%1") : QStringLiteral("signal=%1")).arg(exitCode);
        if (state_ == State::Authorizing && listenerFd >= 0) {
            if (status == QProcess::NormalExit && (exitCode == 126 || exitCode == 127)) {
                channelClosed(QStringLiteral("Automatic routing was not authorized (pkexec %1).").arg(code),
                    PlatformOperationResult::Status::PermissionDenied);
                return;
            }
            QString detail = QStringLiteral("Cannot start the privileged network helper (%1).").arg(code);
            // Keep the helper's own failure, excluding unrelated pkexec or agent output.
            if (output.startsWith("justconnect-network-helper: "))
                detail += " " + QString::fromUtf8(output.left(512)).section('\n', 0, 0);
            channelClosed(detail);
        } else if (state_ != State::Idle || connectionFd >= 0) {
            channelClosed(QStringLiteral("The privileged network helper exited unexpectedly (%1).").arg(code));
        }
    });
    connect(&process, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (error != QProcess::Crashed && state_ == State::Authorizing && listenerFd >= 0)
            channelClosed(QStringLiteral("Cannot launch pkexec (code %1).").arg(int(error)));
    });
    deadline.setSingleShot(true);
    connect(&deadline, &QTimer::timeout, this, [this] {
        const bool authorizing = state_ == State::Authorizing;
        const QString detail = authorizing ? QStringLiteral("The authorization dialog timed out.")
            : QStringLiteral("The network helper timed out (operation=%1 timeout_ms=%2).")
                  .arg(pendingPacket["operation"].toString()).arg(deadline.interval());
        const auto status = authorizing ? PlatformOperationResult::Status::Cancelled
            : PlatformOperationResult::Status::TimedOut;
        // Closing the channel makes the helper restore everything it owns.
        channelClosed(detail, status);
    });
}

LinuxNetworkHelperClient::~LinuxNetworkHelperClient()
{
    connectionNotifier.reset();
    // EOF makes the helper withdraw everything it owns and exit; kill only
    // if it fails to leave within the grace period.
    closeFd(connectionFd);
    listenerNotifier.reset();
    closeFd(listenerFd);
    closeFd(descriptor_);
    if (process.state() == QProcess::Running) {
        process.waitForFinished(3000);
        if (process.state() == QProcess::Running) process.kill();
        process.waitForFinished(1000);
    }
}

LinuxNetworkHelperClient::State LinuxNetworkHelperClient::state() const { return state_; }
qint64 LinuxNetworkHelperClient::helperPID() const { return process.state() == QProcess::Running ? process.processId() : 0; }

void LinuxNetworkHelperClient::setState(State state)
{
    if (state_ == state) return;
    state_ = state;
    emit stateChanged(state);
}

void LinuxNetworkHelperClient::inspect(const QUuid &id)
{
    if (state_ != State::Idle || closeRequested || id.isNull()) {
        emit finished(Operation::Inspect, {PlatformOperationResult::Status::Failed,
            QStringLiteral("Previous helper interaction is incomplete."), true});
        return;
    }
    if (connectionFd < 0 && process.state() != QProcess::NotRunning) {
        emit finished(Operation::Inspect, {PlatformOperationResult::Status::Failed,
            QStringLiteral("The previous network helper is still exiting. Retry recovery."), restorationPending_});
        return;
    }
    attempt_ = id;
    if (connectionFd >= 0) {
        owner_ = id;
        send(Operation::Inspect, State::Inspecting, linuxHelperRequest("probe", id, QUuid::createUuid()));
        return;
    }
    owner_ = {};
    const auto socketName = abstractSocketName();
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    // Linux abstract socket names start with a NUL and have no trailing terminator.
    std::memcpy(address.sun_path + 1, socketName.constData(), size_t(socketName.size()));
    const socklen_t length = socklen_t(offsetof(sockaddr_un, sun_path) + 1 + socketName.size());
    listenerFd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (listenerFd < 0 || ::bind(listenerFd, reinterpret_cast<const sockaddr *>(&address), length) != 0
        || ::listen(listenerFd, 1) != 0) {
        const int error = errno;
        closeFd(listenerFd);
        emit finished(Operation::Inspect, {PlatformOperationResult::Status::Failed,
            QStringLiteral("Cannot listen for the network helper (errno=%1).").arg(error), restorationPending_});
        return;
    }
    listenerNotifier = std::make_unique<QSocketNotifier>(listenerFd, QSocketNotifier::Read);
    connect(listenerNotifier.get(), &QSocketNotifier::activated, this, &LinuxNetworkHelperClient::listenCompleted);
    deadline.start(LinuxHelperAuthorizationTimeoutMs);
    setState(State::Authorizing);
    if (state_ == State::Authorizing) launchHelper(socketName);
}

void LinuxNetworkHelperClient::launchHelper(const QByteArray &socketName)
{
    const auto socketArgument = QStringLiteral("@") + QString::fromUtf8(socketName);
    if (launcher) {
        launcher(&process, {QStringLiteral("justconnect-network-helper"),
            QStringLiteral("--connect"), socketArgument,
            QString::number(::getpid()), QString::number(::getuid())});
        return;
    }
    const auto program = linuxNetworkHelperExecutable();
    if (program.isEmpty()) {
        channelClosed(QStringLiteral("The network helper executable is unavailable."));
        return;
    }
    process.setProgram(QStringLiteral("pkexec"));
    process.setArguments({program, QStringLiteral("--connect"), socketArgument,
        QString::number(::getpid()), QString::number(::getuid())});
    process.start();
}

void LinuxNetworkHelperClient::listenCompleted()
{
    if (listenerFd < 0 || state_ != State::Authorizing) return;
    connectionFd = ::accept4(listenerFd, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
    if (connectionFd < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return;
        channelClosed(QStringLiteral("Cannot accept the network helper connection (errno=%1).").arg(errno));
        return;
    }
    // Only the elevated helper may dial back.
    ucred credentials{};
    socklen_t size = sizeof(credentials);
    if (::getsockopt(connectionFd, SOL_SOCKET, SO_PEERCRED, &credentials, &size) != 0) {
        channelClosed(QStringLiteral("Cannot verify the network helper peer (errno=%1).").arg(errno));
        return;
    }
    if (size != sizeof(credentials) || credentials.uid != authorizedUid) {
        channelClosed(QStringLiteral("An unexpected process answered the helper socket."));
        return;
    }
    closeFd(listenerFd);
    listenerNotifier.reset();
    connectionNotifier = std::make_unique<QSocketNotifier>(connectionFd, QSocketNotifier::Read);
    connect(connectionNotifier.get(), &QSocketNotifier::activated, this, &LinuxNetworkHelperClient::connectionReady);
    owner_ = attempt_;
    send(Operation::Inspect, State::Inspecting, linuxHelperRequest("probe", attempt_, QUuid::createUuid()));
}

void LinuxNetworkHelperClient::connectionReady()
{
    while (connectionFd >= 0 && connectionNotifier && readFrame()) {
        // Drain everything the helper sent in this activation.
    }
}

bool LinuxNetworkHelperClient::readFrame()
{
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))];
    for (;;) {
        // expected==0: collecting the 4-byte length header; otherwise the
        // whole frame (header + body) is reassembled into buffer.
        const qint64 need = expected == 0 ? 4 : expected;
        const qint64 have = buffer.size();
        if (have >= need) {
            if (expected == 0) {
                const auto length = qFromBigEndian<quint32>(buffer.constData());
                if (length == 0 || length > quint32(LinuxHelperRequestBytes)) {
                    channelClosed(QStringLiteral("The network helper sent an out-of-bound frame."));
                    return false;
                }
                // Keep the received header bytes and let the receive block below
                // grow the buffer for the body; resizing to the full frame here
                // would make the next pass believe the body already arrived.
                expected = 4 + qint64(length);
                continue;
            }
            QJsonParseError error;
            const auto document = QJsonDocument::fromJson(QByteArray::fromRawData(buffer.constData() + 4, buffer.size() - 4), &error);
            buffer.clear();
            expected = 0;
            if (!document.isObject()) {
                channelClosed(QStringLiteral("Invalid network helper JSON (code=%1 offset=%2).").arg(int(error.error)).arg(error.offset));
                return false;
            }
            handleReply(document.object());
            return true;
        }
        buffer.resize(int(need));
        iovec vector{};
        vector.iov_base = buffer.data() + have;
        vector.iov_len = size_t(need - have);
        msghdr message{};
        message.msg_iov = &vector;
        message.msg_iovlen = 1;
        message.msg_control = control;
        message.msg_controllen = sizeof(control);
        const auto received = ::recvmsg(connectionFd, &message, MSG_CMSG_CLOEXEC);
        if (received == 0) {
            channelClosed({});
            return false;
        }
        if (received < 0) {
            const int error = errno;
            buffer.resize(have);
            if (error == EAGAIN || error == EWOULDBLOCK) return false;
            if (error == EINTR) continue;
            channelClosed(QStringLiteral("Cannot read the network helper reply (errno=%1).").arg(error));
            return false;
        }
        bool invalid = message.msg_flags & MSG_CTRUNC;
        for (auto header = CMSG_FIRSTHDR(&message); header; header = CMSG_NXTHDR(&message, header)) {
            if (header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS) continue;
            for (size_t i = 0; CMSG_LEN(i + sizeof(int)) <= header->cmsg_len; i += sizeof(int)) {
                int passed;
                std::memcpy(&passed, CMSG_DATA(header) + i, sizeof(int));
                if (state_ == State::Applying && descriptor_ < 0) descriptor_ = passed;
                else { ::close(passed); invalid = true; }
            }
        }
        if (invalid) {
            channelClosed(QStringLiteral("The network helper sent unexpected or truncated descriptors."));
            return false;
        }
        if (received < need - have) buffer.resize(int(have + received));
    }
}

void LinuxNetworkHelperClient::handleReply(const QJsonObject &packet)
{
    deadline.stop();
    const auto result = parseLinuxHelperResponse(packet, pendingPacket);
    if (!result) {
        channelClosed(QStringLiteral("The network helper reply is malformed."));
        return;
    }
    if (state_ == State::Applying && result->succeeded()) {
        ownedDevice_ = parseLinuxHelperDevice(packet);
        if (!ownedDevice_ || descriptor_ < 0) {
            channelClosed(QStringLiteral("The network helper device or descriptor is missing or invalid."));
            return;
        }
    }
    pendingPacket = {};
    const auto operation = currentOperation;
    currentOperation = Operation::Inspect;
    switch (state_) {
    case State::Inspecting:
        dnsMode_ = parseLinuxHelperDnsMode(packet);
        if (result->succeeded()) restorationPending_ = false;
        setState(State::Idle);
        emit finished(operation, *result);
        return;
    case State::Applying:
        if (result->succeeded()) {
            ownedConfiguration_ = std::move(appliedConfiguration);
            dnsMode_ = parseLinuxHelperDnsMode(packet);
            setState(State::Active);
        } else {
            // The helper rolled its partial session back; keep the channel so
            // a retry skips the polkit prompt.
            closeFd(descriptor_);
            appliedConfiguration = {};
            setState(State::Idle);
        }
        emit finished(operation, *result);
        return;
    case State::Extending:
    case State::Reconciling:
        setState(State::Active);
        emit finished(operation, *result);
        return;
    case State::Restoring:
        ownedDevice_.reset();
        ownedConfiguration_.reset();
        closeFd(descriptor_);
        // A failed restore retains the helper's ownership record: the capture
        // stays attached and only a retried restore over the same channel can
        // withdraw it. Returning to the active state keeps that retry possible;
        // dropping to Idle here would leave every later apply answered with
        // "a capture is already active" until the helper process restarts.
        if (result->succeeded()) restorationPending_ = false;
        setState(result->succeeded() ? State::Idle : State::Active);
        emit finished(operation, *result);
        return;
    case State::Idle:
        if (operation == Operation::Close) emit finished(operation, *result);
        return;
    default:
        return;
    }
}

void LinuxNetworkHelperClient::channelClosed(const QString &detail,
    PlatformOperationResult::Status status)
{
    deadline.stop();
    const auto state = state_;
    const auto operation = currentOperation;
    closeFd(connectionFd);
    connectionNotifier.reset();
    closeFd(listenerFd);
    listenerNotifier.reset();
    closeFd(descriptor_);
    closeRequested = false;
    buffer.clear();
    expected = 0;
    ownedDevice_.reset();
    ownedConfiguration_.reset();
    appliedConfiguration = {};
    dnsMode_.clear();
    currentOperation = Operation::Inspect;
    pendingPacket = {};
    setState(State::Idle);
    const PlatformOperationResult failure{status, detail.isEmpty()
        ? QStringLiteral("The network helper connection closed during %1.").arg(QVariant::fromValue(state).toString())
        : detail, restorationPending_};
    if (state == State::Active) emit ownershipLost(failure);
    else if (state != State::Idle || operation == Operation::Close) emit finished(operation, failure);
}

void LinuxNetworkHelperClient::send(Operation operation, State state, const QJsonObject &packet)
{
    currentOperation = operation;
    pendingPacket = packet;
    deadline.start(LinuxHelperOperationTimeoutMs);
    setState(state);
    if (state_ != state || currentOperation != operation) return;
    auto frame = QJsonDocument(packet).toJson(QJsonDocument::Compact);
    if (frame.size() > LinuxHelperRequestBytes) {
        channelClosed(QStringLiteral("The network helper request is too large (%1 bytes).").arg(frame.size()));
        return;
    }
    const auto length = qToBigEndian(quint32(frame.size()));
    frame.prepend(reinterpret_cast<const char *>(&length), sizeof(length));
    if (!writeAll(connectionFd, frame)) {
        const int error = errno;
        channelClosed(QStringLiteral("Cannot send %1 to the network helper (errno=%2).")
            .arg(packet["operation"].toString()).arg(error));
    }
}

void LinuxNetworkHelperClient::apply(const QUuid &id, const LinuxHelperConfiguration &configuration)
{
    if (state_ != State::Idle || connectionFd < 0 || closeRequested) {
        emit finished(Operation::Apply, {PlatformOperationResult::Status::Failed,
            QStringLiteral("Previous helper interaction is incomplete."), true});
        return;
    }
    appliedConfiguration = configuration;
    restorationPending_ = true;
    owner_ = id;
    send(Operation::Apply, State::Applying, linuxHelperApplyRequest(id, QUuid::createUuid(), configuration));
}

void LinuxNetworkHelperClient::extend(const QStringList &addresses)
{
    if (state_ != State::Active || connectionFd < 0) {
        emit finished(Operation::Extend, {PlatformOperationResult::Status::Failed,
            QStringLiteral("No active network capture to extend."), true});
        return;
    }
    send(Operation::Extend, State::Extending, linuxHelperExtendRequest(owner_, QUuid::createUuid(), addresses));
}

void LinuxNetworkHelperClient::reconcile(const QStringList &prefixes)
{
    if (state_ != State::Active || connectionFd < 0) {
        emit finished(Operation::Routes, {PlatformOperationResult::Status::Failed,
            QStringLiteral("No active network capture to reconcile."), true});
        return;
    }
    send(Operation::Routes, State::Reconciling, linuxHelperRoutesRequest(owner_, QUuid::createUuid(), prefixes));
}

void LinuxNetworkHelperClient::restore()
{
    if (state_ != State::Active || connectionFd < 0) {
        emit finished(Operation::Restore, {PlatformOperationResult::Status::Failed,
            QStringLiteral("No active network capture to restore."), true});
        return;
    }
    send(Operation::Restore, State::Restoring, linuxHelperRequest("restore", owner_, QUuid::createUuid()));
}

void LinuxNetworkHelperClient::close()
{
    if (state_ != State::Idle || connectionFd < 0 || closeRequested) return;
    closeRequested = true;
    send(Operation::Close, State::Idle, linuxHelperRequest("close", attempt_, QUuid::createUuid()));
}

void LinuxNetworkHelperClient::cancel()
{
    if (state_ == State::Idle || state_ == State::Active) return;
    channelClosed(QStringLiteral("The operation was cancelled."), PlatformOperationResult::Status::Cancelled);
}
