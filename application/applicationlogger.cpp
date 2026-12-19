#include "applicationlogger.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QIODevice>
#include <QMetaObject>
#include <QRecursiveMutex>
#include <QThread>

#include <cstdio>

namespace
{
ApplicationLogger *messageHandlerTarget = nullptr;
QRecursiveMutex messageHandlerMutex;

QString currentTimestamp()
{
    return QDateTime::currentDateTime().toString("yyyy/MM/dd hh:mm:ss");
}

QString messageTypeName(QtMsgType type)
{
    switch (type)
    {
    case QtDebugMsg:
        return "DEBUG";
    case QtInfoMsg:
        return "INFO";
    case QtWarningMsg:
        return "WARNING";
    case QtCriticalMsg:
        return "CRITICAL";
    case QtFatalMsg:
        return "FATAL";
    }

    return "UNKNOWN";
}
}

ApplicationLogger::ApplicationLogger(QObject *parent)
    : QObject(parent),
      standardOutput(stdout, QIODevice::WriteOnly)
{
    writeStandardOutput(
        "=== Log started at " + currentTimestamp()
        + " with " + QCoreApplication::applicationName()
        + " " + QCoreApplication::applicationVersion()
        + " ==="
    );

    {
        QMutexLocker locker(&messageHandlerMutex);
        messageHandlerTarget = this;
        previousMessageHandler = qInstallMessageHandler(ApplicationLogger::qtMessageHandler);
    }
}

ApplicationLogger::~ApplicationLogger()
{
    {
        QMutexLocker locker(&messageHandlerMutex);
        if (messageHandlerTarget == this)
        {
            messageHandlerTarget = nullptr;
            qInstallMessageHandler(previousMessageHandler);
        }
    }

    writeStandardOutput("=== Log ended at " + currentTimestamp() + " ===");
}

void ApplicationLogger::appendCoreOutput(const QString &output)
{
    const auto prefix = "[CORE] " + currentTimestamp() + " ";
    auto entry = prefix + output;
    if (output.contains(u'\n')) entry.replace(u'\n', "\n" + prefix);
    publishEntry(entry);
}

void ApplicationLogger::qtMessageHandler(
    QtMsgType type,
    const QMessageLogContext &context,
    const QString &message
)
{
    Q_UNUSED(context)

    QMutexLocker locker(&messageHandlerMutex);
    if (messageHandlerTarget != nullptr)
    {
        messageHandlerTarget->publishEntry("[" + messageTypeName(type) + "] " + currentTimestamp() + " " + message.trimmed());
    }
}

void ApplicationLogger::publishEntry(const QString &entry)
{
    if (QThread::currentThread() != thread()) {
        QMetaObject::invokeMethod(this, [this, entry] { publishEntry(entry); }, Qt::QueuedConnection);
        return;
    }
    emit entryAdded(entry);
    writeStandardOutput(entry);
}

void ApplicationLogger::writeStandardOutput(const QString &output)
{
    standardOutput << output;
    if (!output.endsWith('\n'))
    {
        standardOutput << '\n';
    }
    standardOutput.flush();
}
