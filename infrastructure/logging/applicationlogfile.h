#ifndef APPLICATIONLOGFILE_H
#define APPLICATIONLOGFILE_H

#include <QFile>
#include <QObject>

class ApplicationLogFile : public QObject
{
Q_OBJECT

public:
    explicit ApplicationLogFile(const QString &filePath, QObject *parent = nullptr);
    ~ApplicationLogFile() override;

    QString filePath() const { return file.fileName(); }
    bool isOpen() const { return file.isOpen(); }

    void appendEntry(const QString &entry);

private:
    bool rotate();
    QFile file;
};

#endif // APPLICATIONLOGFILE_H
