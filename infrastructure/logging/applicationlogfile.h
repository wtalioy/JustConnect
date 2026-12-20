#ifndef APPLICATIONLOGFILE_H
#define APPLICATIONLOGFILE_H

#include <QFile>
#include <QObject>
#include <QRecursiveMutex>

class ApplicationLogger;

class ApplicationLogFile : public QObject
{
Q_OBJECT

public:
    explicit ApplicationLogFile(const QString &filePath, QObject *parent = nullptr);
    ~ApplicationLogFile() override;

    QString filePath() const { QMutexLocker locker(&mutex); return file.fileName(); }
    bool isOpen() const { QMutexLocker locker(&mutex); return file.isOpen(); }

    void attach(ApplicationLogger &logger);
    void appendEntry(const QString &entry);

private:
    bool rotate();
    mutable QRecursiveMutex mutex;
    QFile file;
};

#endif // APPLICATIONLOGFILE_H
