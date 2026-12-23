#include "infrastructure/process/command.h"
#include <QElapsedTimer>
#include <QFileInfo>
#include <QMetaEnum>
#include <QProcess>
#include <QProcessEnvironment>

PlatformCommandResult runPlatformCommand(const QString &program, const QStringList &arguments, int timeoutMs,
                                        const QProcessEnvironment &inherited)
{
    using Status = PlatformOperationResult::Status;
    QProcess process;
    auto environment = inherited;
    environment.insert("LC_ALL", "C");
    process.setProcessEnvironment(environment);
    QElapsedTimer elapsed;
    elapsed.start();
    const auto remaining = [&] {
        return timeoutMs < 0 ? -1 : int(qMax<qint64>(0, timeoutMs - elapsed.elapsed()));
    };
    const auto detail = [&](const QString &reason) {
        return QFileInfo(program).fileName() + ": " + reason + " elapsed_ms=" + QString::number(elapsed.elapsed());
    };
    process.start(program, arguments);
    const bool started = process.waitForStarted(remaining());
    if (!started || !process.waitForFinished(remaining())) {
        const auto error = process.error();
        const bool timedOut = error == QProcess::Timedout;
        QString reason = started ? "stage=run" : "stage=start";
        if (timedOut) reason += " operation timed out timeout_ms=" + QString::number(timeoutMs);
        else reason += " error=" + QString::fromLatin1(QMetaEnum::fromType<QProcess::ProcessError>().valueToKey(error));
        if (error == QProcess::FailedToStart) {
            const QFileInfo executable(program);
            if (executable.isAbsolute()) {
                if (!executable.exists()) reason += " executable=missing";
                else if (!executable.isExecutable()) reason += " executable=not_executable";
            }
        }
        if (process.state() != QProcess::NotRunning) { process.kill(); process.waitForFinished(PlatformCommandCleanupTimeoutMs); }
        return {{timedOut ? Status::TimedOut : Status::Failed, detail(reason)}, {},
                started ? QString::fromUtf8(process.readAllStandardError()) : QString{}};
    }
    const QString output = QString::fromUtf8(process.readAllStandardOutput()).trimmed();
    const QString error = QString::fromUtf8(process.readAllStandardError());
    if (process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0 || output.startsWith("You need administrator access")) {
        const QString diagnostic = output + error;
        Status status = Status::Failed;
        if ((diagnostic.contains("(-128)") || diagnostic.contains("(-60006)"))) status = Status::Cancelled;
        else if (diagnostic.contains("(-1743)") || diagnostic.contains("(-60005)") || output.startsWith("You need administrator access") || diagnostic.contains("permission denied", Qt::CaseInsensitive)
                 || diagnostic.contains("operation not permitted", Qt::CaseInsensitive)
                 || diagnostic.contains("not authorized", Qt::CaseInsensitive)) status = Status::PermissionDenied;
        const auto reason = process.exitStatus() == QProcess::CrashExit ? "crash " : "exit ";
        return {{status, detail(reason + QString::number(process.exitCode()))}, output, error};
    }
    return {{}, output, error};
}
