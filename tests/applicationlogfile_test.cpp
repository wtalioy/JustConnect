#include <QCoreApplication>
#include <QDebug>
#include <QDir>
#include <QFile>
#include <QProcess>
#include <QTemporaryDir>
#include <cstdlib>
#include <thread>

#include "application/applicationlogger.h"
#include "infrastructure/logging/applicationlogfile.h"

namespace
{
bool writesApplicationLogEntries()
{
    QTemporaryDir temporaryDirectory;
    if (!temporaryDirectory.isValid())
    {
        qCritical() << "Unable to create temporary directory";
        return false;
    }

    const QString logPath = temporaryDirectory.filePath("core.log");
    {
        ApplicationLogFile logFile(logPath);
        if (!logFile.isOpen() || logFile.filePath() != logPath)
        {
            qCritical() << "Application log file did not open the requested path";
            return false;
        }

        logFile.appendEntry("[INFO] application event");
        logFile.appendEntry("[CORE] standard output\n[CORE] continued standard output");
    }

    QFile logFile(logPath);
    if (!logFile.open(QIODevice::ReadOnly | QIODevice::Text))
    {
        qCritical() << "Unable to read generated application log";
        return false;
    }

    const QString contents = QString::fromUtf8(logFile.readAll());
    if (!contents.contains("=== Log started at ")
        || !contents.contains(" with LogFileTest 1.0 ===\n")
        || !contents.contains("[INFO] application event\n")
        || !contents.contains("[CORE] standard output\n[CORE] continued standard output\n")
        || !contents.contains("=== Log ended at "))
    {
        qCritical().noquote() << "writesApplicationLogEntries failed:\n" << contents;
        return false;
    }
    return true;
}

QByteArray read(const QString &path)
{
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray{};
}

bool preservesLastWaitAndLimitsHistory()
{
    QTemporaryDir dir;
    if (!dir.isValid()) return false;
    const auto path = dir.filePath("core.log");
    const auto previous = path + ".previous";
    if (QProcess::execute(QCoreApplication::applicationFilePath(), {"--abrupt-exit", path}) != 0) return false;
    {
        ApplicationLogFile log(path);
        if (!log.isOpen() || !read(previous).endsWith("event=disconnect.wait\n") || read(path).contains("disconnect.wait")) return false;
        for (int i = 0; i < 32; ++i) log.appendEntry(QString(16384, QChar(0x4e2d)));
        log.appendEntry("event=released");
    }
    const auto prior = read(previous), current = read(path);
    if (prior.isEmpty() || prior.contains("disconnect.wait") || prior.size() > 1024 * 1024
        || !current.contains("event=released") || current.size() > 1024 * 1024) return false;
#ifndef Q_OS_WIN
    for (const auto &name : {path, previous}) {
        if (QFile::permissions(name) & (QFile::ReadGroup | QFile::ReadOther)) return false;
    }
    const auto alias = dir.filePath("alias.log");
    if (!QFile::link(path, alias) || ApplicationLogFile(alias).isOpen() || read(path) != current) return false;
#endif
    if (!QFile::remove(previous) || !QDir().mkdir(previous)) return false;
    {
        ApplicationLogFile log(path);
        log.appendEntry("event=next");
    }
    const auto appended = read(path);
    return appended.startsWith(current) && appended.contains("event=next");
}
}

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);
    QCoreApplication::setApplicationName("LogFileTest");
    QCoreApplication::setApplicationVersion("1.0");
    if (argc == 3 && app.arguments().at(1) == "--abrupt-exit") {
        ApplicationLogFile log(app.arguments().at(2));
        ApplicationLogger logger;
        log.attach(logger);
        std::thread([] { qWarning("event=disconnect.wait"); }).join();
        std::_Exit(0);
    }
    return writesApplicationLogEntries() && preservesLastWaitAndLimitsHistory() ? 0 : 1;
}
