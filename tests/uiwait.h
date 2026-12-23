#pragma once
#include <QElapsedTimer>
#include <QEventLoop>
#include <QTimer>
#include <cstdlib>
#include <iostream>

namespace UiWait {
inline constexpr int OperationTimeoutMs=10000;
#ifdef Q_OS_WIN
// A fresh WebView2 process on the hosted runner can take 15 seconds before navigation starts.
inline constexpr int BrowserStartupTimeoutMs=25000;
#else
inline constexpr int BrowserStartupTimeoutMs=15000;
#endif

template<class Predicate> void until(const char *file,int line,Predicate done,int timeoutMs=OperationTimeoutMs) {
    // A successful predicate may consume a semaphore permit.
    if (done()) return;
    QElapsedTimer elapsed;
    elapsed.start();
    QEventLoop loop;
    QTimer poll;
    bool ready=false;
    QObject::connect(&poll,&QTimer::timeout,&loop,[&] {
        ready=done();
        if (ready || elapsed.elapsed()>=timeoutMs) loop.quit();
    });
    poll.start(5);
    loop.exec();
    if (!ready) {
        std::cerr<<file<<':'<<line<<": FAIL: Qt UI operation timed out\n";
        std::exit(1);
    }
}
}
