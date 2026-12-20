#ifndef APPLICATIONLOGGER_H
#define APPLICATIONLOGGER_H

#include <QLoggingCategory>
#include <QObject>
#include <QTextStream>

class ApplicationLogger : public QObject
{
Q_OBJECT

public:
    explicit ApplicationLogger(QObject *parent = nullptr);
    ~ApplicationLogger() override;

    static QString startMessage();
    static QString endMessage();
    void appendCoreOutput(const QString &output);

signals:
    void entryAdded(const QString &entry);

private:
    static void qtMessageHandler(
        QtMsgType type,
        const QMessageLogContext &context,
        const QString &message
    );

    void publishEntry(const QString &entry);
    void writeStandardOutput(const QString &output);

    QTextStream standardOutput;
    QtMessageHandler previousMessageHandler = nullptr;
};

#endif // APPLICATIONLOGGER_H
