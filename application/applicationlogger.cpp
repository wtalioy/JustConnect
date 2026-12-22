#include "applicationlogger.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QIODevice>
#include <QRecursiveMutex>
#include <QRegularExpression>

#include <cstdio>

namespace
{
ApplicationLogger *messageHandlerTarget = nullptr;
QRecursiveMutex messageHandlerMutex;

QString currentTimestamp()
{
    return QDateTime::currentDateTime().toString("yyyy/MM/dd hh:mm:ss.zzz");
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
    writeStandardOutput(startMessage());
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

    writeStandardOutput(endMessage());
}

QString ApplicationLogger::startMessage()
{
    return "=== Log started at " + currentTimestamp() + " with " + QCoreApplication::applicationName()
        + " " + QCoreApplication::applicationVersion() + " ===";
}

QString ApplicationLogger::endMessage()
{
    return "=== Log ended at " + currentTimestamp() + " ===";
}

void ApplicationLogger::appendCoreOutput(const QString &output)
{
    QMutexLocker locker(&messageHandlerMutex);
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

void ApplicationLogger::publishEntry(QString entry)
{
    // Platform and Qt messages can include URLs, home paths or an entire credential header.
    static const QRegularExpression sensitive(QStringLiteral(R"(
          \b(?:https?|wss?|socks5h?|file)://[^\s"<>]+
        | (?:[a-z]:[\\/]+Users[\\/]+|/(?:home|Users)/)[^/\\\r\n]+
        | (\b(?:user(?:name)?|account|password|passwd|(?:access_|refresh_|id_)?token|client_secret|
                otp|totp|authorization|cookie|session_?id)["']?\h*[:=]\h*)
          (?:"(?:\\.|[^"\\\r\n])*"|[^\r\n]+)
    )"), QRegularExpression::CaseInsensitiveOption | QRegularExpression::ExtendedPatternSyntaxOption);
    entry.replace(sensitive, QStringLiteral("\\1[redacted]"));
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
