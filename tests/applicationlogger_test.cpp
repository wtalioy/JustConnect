#include <QCoreApplication>
#include <QDebug>
#include <QLoggingCategory>
#include <QRegularExpression>
#include <QThread>

#include "application/applicationlogger.h"

Q_LOGGING_CATEGORY(backgroundLog, "logger.background")

namespace
{
bool publishesQtAndCoreEntries()
{
    QStringList entries;
    {
        ApplicationLogger logger;
        QObject::connect(&logger, &ApplicationLogger::entryAdded, &logger,
                         [&entries](const QString &entry) { entries.append(entry); });

        qInfo().noquote() << "application event";
        QThread *loggingThread = QThread::create(
            []() { qCWarning(backgroundLog).noquote() << "background warning"; }
        );
        loggingThread->start();
        loggingThread->wait();
        delete loggingThread;
        QCoreApplication::processEvents();

        logger.appendCoreOutput("standard output\ncontinued standard output");
        logger.appendCoreOutput("error output");
    }

    const QString timestampPattern = R"(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d{3})";
    const bool entriesArePublished = entries.size() == 4
        && QRegularExpression(
               "^\\[INFO\\] " + timestampPattern + " application event$"
           ).match(entries.at(0)).hasMatch()
        && QRegularExpression(
               "^\\[WARNING\\] " + timestampPattern + " background warning$"
           ).match(entries.at(1)).hasMatch()
        && QRegularExpression("^\\[CORE\\] (" + timestampPattern
            + ") standard output\n\\[CORE\\] \\1 continued standard output$").match(entries.at(2)).hasMatch()
        && QRegularExpression("^\\[CORE\\] " + timestampPattern + " error output$").match(entries.at(3)).hasMatch();

    if (!entriesArePublished)
    {
        qCritical() << "publishesQtAndCoreEntries failed";
        return false;
    }
    return true;
}

bool protectsSharedLogs()
{
    ApplicationLogger logger;
    QStringList entries;
    QObject::connect(&logger, &ApplicationLogger::entryAdded, &logger,
                     [&entries](const QString &entry) { entries.append(entry); });
    qWarning().noquote() << "web status=403 https://private.invalid/callback?code=fixture link_failed";
    qWarning().noquote() << R"(file C:\Users\private name\app.log /home/private/app.log /Users/private/app.log)";
    logger.appendCoreOutput("stage=sign_in user:private\nAuthorization: Bearer private\nCookie: sid=private\n"
                            R"({"access_token":"private","password":"a \"private\" value","status":403})");
    const QString recovery = "connection=fedcba98 event=disconnect.wait network=released core=stopping "
                             "core_step=closing_listeners elapsed_ms=3004";
    qWarning().noquote() << recovery;
    const auto text = entries.join('\n');
    return entries.size()==4 && !text.contains("private") && !text.contains("code=fixture")
        && text.contains("status=403") && text.contains("link_failed") && text.contains("stage=sign_in")
        && text.contains("[redacted]") && text.contains(R"("status":403)") && text.endsWith(recovery);
}
}

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);
    QCoreApplication::setApplicationName("LoggerTest");
    QCoreApplication::setApplicationVersion("1.0");
    return publishesQtAndCoreEntries() && protectsSharedLogs() ? 0 : 1;
}
