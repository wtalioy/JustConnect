#include "infrastructure/process/command.h"
#include <QCoreApplication>
#include <QTemporaryDir>
#include <QThread>
#include <csignal>
#include <cstdio>
#include <iostream>
#include <stdexcept>

static void check(bool ok, const char *message) { if (!ok) throw std::runtime_error(message); }
int main(int argc, char **argv) try
{
    QCoreApplication app(argc, argv);
    if (app.arguments().contains("--environment")) {
        check(qEnvironmentVariable("JC_COMMAND_TEST_INSIDE") == "visible"
            && !qEnvironmentVariableIsSet("JC_COMMAND_TEST_OUTSIDE"), "A privileged command inherited an unintended environment");
        return 0;
    }
    if (app.arguments().size()>1) {
#ifdef Q_OS_UNIX
        if (app.arguments()[1]=="--terminate") { std::raise(SIGTERM); return 7; }
#endif
        if (app.arguments()[1]=="--denied") { std::cerr << "Operation not permitted\n"; return 1; }
        std::cerr << "private diagnostic\nJCDNS phase=nrpt elapsed_ms=123\n" << std::flush;
        std::cout << "partial" << std::flush;
        if (app.arguments()[1]=="--hang") QThread::sleep(5);
        return 7;
    }
    using Status = PlatformOperationResult::Status;
    qputenv("JC_COMMAND_TEST_OUTSIDE", "hidden");
    auto isolated = QProcessEnvironment::systemEnvironment();
    isolated.remove("JC_COMMAND_TEST_OUTSIDE");
    isolated.insert("JC_COMMAND_TEST_INSIDE", "visible");
    check(runPlatformCommand(app.applicationFilePath(), {"--environment"}, 2000, isolated).result.succeeded(),
        "Explicit command environment failed to isolate inherited variables");
    check(runPlatformCommand(app.applicationFilePath(), {"--denied"}).result.status == Status::PermissionDenied,
          "Kernel operation permission denial lost its classification");
    QTemporaryDir privateDirectory;
    check(privateDirectory.isValid(), "Cannot create test command directory");
    const auto missing = runPlatformCommand(privateDirectory.filePath("missing-tool"), {"private-argument"});
    check(missing.result.status == Status::Failed && missing.result.detail.contains("missing-tool")
          && missing.result.detail.contains("stage=start") && missing.result.detail.contains("executable=missing")
          && !missing.result.detail.contains(privateDirectory.path()) && !missing.result.detail.contains("private-argument"),
          "Failed start lost the cause or exposed the installation directory or argument");
    const auto failed = runPlatformCommand(app.applicationFilePath(), {"--fail", "private-argument"});
    check(failed.result.status==Status::Failed && failed.standardError.contains("JCDNS phase=nrpt")
          && failed.result.detail.contains("exit 7") && failed.result.detail.contains("elapsed_ms=")
          && !failed.result.detail.contains(app.applicationDirPath()) && !failed.result.detail.contains("private"),
          "Failed command lost exit diagnostics or exposed private data");
#ifdef Q_OS_UNIX
    const auto terminated = runPlatformCommand(app.applicationFilePath(), {"--terminate"});
    check(terminated.result.status == Status::Failed && terminated.result.detail.contains("crash "),
          "Terminated process reported an ordinary nonzero exit or timeout");
#endif
    const auto timed = runPlatformCommand(app.applicationFilePath(), {"--hang"}, 2000);
    check(timed.result.status==Status::TimedOut && timed.output.isEmpty()
          && timed.result.detail.contains("stage=run") && timed.result.detail.contains("timeout_ms=2000")
          && !timed.result.detail.contains(app.applicationDirPath()) && !timed.result.detail.contains("private")
          && timed.standardError.contains("JCDNS phase=nrpt"), "Timeout lost the command phase or exposed private output");
    std::cout << "PASS: exit and timeout preserve private stderr without publishing partial results\n";
    return 0;
} catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
}
