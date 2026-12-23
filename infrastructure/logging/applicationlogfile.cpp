#include "applicationlogfile.h"

#include "application/applicationlogger.h"
#include <QDebug>
#include <QFileInfo>
#include <QSaveFile>

namespace
{
constexpr qint64 MaxLogBytes = 1024 * 1024;
constexpr auto PrivateLog = QFile::ReadOwner | QFile::WriteOwner;
}

ApplicationLogFile::ApplicationLogFile(const QString &filePath, QObject *parent)
    : QObject(parent), file(filePath)
{
    if (QFileInfo(file).isSymLink()) {
        qWarning() << "Rejected symbolic link for application log";
        return;
    }
    if (!file.open(QIODevice::ReadWrite, PrivateLog)) {
        qWarning() << "Cannot open application log" << file.error();
        return;
    }
#ifndef Q_OS_WIN
    if (!file.setPermissions(PrivateLog)) {
        qWarning() << "Cannot restrict application log permissions" << file.error();
        file.close();
        return;
    }
#endif
    if (file.size() && !rotate()) {
        qWarning() << "Cannot archive application log, appending to current file";
        if (!file.seek(file.size())) { file.close(); return; }
    }
    appendEntry(ApplicationLogger::startMessage());
}

ApplicationLogFile::~ApplicationLogFile()
{
    if (file.isOpen()) appendEntry(ApplicationLogger::endMessage());
}

void ApplicationLogFile::attach(ApplicationLogger &logger)
{
    // A shutdown warning must reach disk even when the GUI no longer processes events.
    connect(&logger, &ApplicationLogger::entryAdded, this, &ApplicationLogFile::appendEntry, Qt::DirectConnection);
}

bool ApplicationLogFile::rotate()
{
    // Keep the tail of a killed session until its replacement is safely written.
    QSaveFile previous(file.fileName() + ".previous");
    const auto offset = qMax<qint64>(0, file.size() - MaxLogBytes);
    if (!file.seek(offset) || QFileInfo(previous.fileName()).isSymLink() || !previous.open(QIODevice::WriteOnly)) return false;
#ifndef Q_OS_WIN
    if (!previous.setPermissions(PrivateLog)) return false;
#endif
    auto tail = file.read(MaxLogBytes);
    if (offset) tail.remove(0, tail.indexOf('\n') + 1);
    return file.error() == QFile::NoError && previous.write(tail) == tail.size()
        && previous.commit() && file.resize(0);
}

void ApplicationLogFile::appendEntry(const QString &entry)
{
    QMutexLocker locker(&mutex);
    if (!file.isOpen()) return;
    auto bytes = entry.toUtf8();
    if (!bytes.endsWith('\n')) bytes.append('\n');
    if (bytes.size() > MaxLogBytes) bytes = "[WARNING] log_entry_too_large\n";
    if (file.pos() + bytes.size() > MaxLogBytes && !rotate()) {
        file.close();
        qWarning() << "Log full and cannot archive previous entries";
        return;
    }
    if (file.write(bytes) != bytes.size() || !file.flush()) {
        const auto error = file.error();
        file.close();
        qWarning() << "Log write failed" << error;
    }
}
