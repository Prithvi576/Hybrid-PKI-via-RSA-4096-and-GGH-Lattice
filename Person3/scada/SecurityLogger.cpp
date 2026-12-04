#include "SecurityLogger.h"

#include <fstream>
#include <iostream>
#include <ctime>

using namespace std;

void SecurityLogger::writeLog(
    const string& level,
    const string& message)
{
    ofstream logFile(
        "scada_security.log",
        ios::app
    );

    if (!logFile.is_open())
    {
        cerr << "Unable to open log file"
                  << endl;
        return;
    }

    std::time_t currentTime = std::time(nullptr);

    string timeString =
        std::ctime(&currentTime);

    // Remove newline added by ctime()
    if (!timeString.empty() &&
        timeString.back() == '\n')
    {
        timeString.pop_back();
    }

    logFile << "[" << timeString << "] "
            << "[" << level << "] "
            << message
            << endl;

    logFile.close();

    // Also display on terminal
    cout << "[" << level << "] "
              << message
              << endl;
}


void SecurityLogger::info(
    const string& message)
{
    writeLog("INFO", message);
}


void SecurityLogger::warning(
    const string& message)
{
    writeLog("WARNING", message);
}


void SecurityLogger::alert(
    const string& message)
{
    writeLog("ALERT", message);
}