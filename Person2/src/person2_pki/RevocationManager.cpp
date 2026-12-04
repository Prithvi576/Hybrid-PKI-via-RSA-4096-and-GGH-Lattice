
#include "RevocationManager.h"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <iostream>
#include <string>

using namespace std;

namespace
{
    bool normalizeHexSerial(
        const string& input,
        string& normalized)
    {
        normalized.clear();

        if (input.empty())
        {
            return false;
        }

        for (unsigned char ch : input)
        {
            if (!std::isxdigit(ch))
            {
                return false;
            }

            normalized += static_cast<char>(std::toupper(ch));
        }

        const size_t firstNonZero = normalized.find_first_not_of('0');

        if (firstNonZero == string::npos)
        {
            normalized = "0";
        }
        else
        {
            normalized.erase(0, firstNonZero);
        }

        return true;
    }
}

RevocationManager::RevocationManager()
    : revokedSerialNumbers()
{
}

bool RevocationManager::revokeCertificate(
    const string& serialNumber)
{
    if (serialNumber.empty() || isRevoked(serialNumber))
    {
        return false;
    }

    revokedSerialNumbers.push_back(serialNumber);
    return true;
}

bool RevocationManager::isRevoked(
    const string& serialNumber) const
{
    if (serialNumber.empty())
    {
        return false;
    }

    return std::find(
        revokedSerialNumbers.begin(),
        revokedSerialNumbers.end(),
        serialNumber
    ) != revokedSerialNumbers.end();
}

bool RevocationManager::revokeCertificateInFile(
    const string& serialNumber,
    const string& revocationFilePath) const
{
    string normalizedSerial;

    if (revocationFilePath.empty() ||
        !normalizeHexSerial(serialNumber, normalizedSerial))
    {
        return false;
    }

    // Require an existing, readable file. Do not silently create a
    // replacement denylist if the configured file is missing.
    ifstream input(revocationFilePath);

    if (!input.is_open())
    {
        return false;
    }

    string line;

    while (std::getline(input, line))
    {
        // Ignore blank lines; all nonblank entries must be hex serials.
        if (line.empty())
        {
            continue;
        }

        string existingSerial;

        if (!normalizeHexSerial(line, existingSerial))
        {
            return false;
        }

        if (existingSerial == normalizedSerial)
        {
            return false; // Already revoked.
        }
    }

    if (input.bad())
    {
        return false;
    }

    input.close();

    ofstream output(
        revocationFilePath,
        ios::out | ios::app
    );

    if (!output.is_open())
    {
        return false;
    }

    output << normalizedSerial << '\n';
    output.flush();

    return output.good();
}

void RevocationManager::displayRevokedCertificates() const
{
    cout << "\n===== REVOKED CERTIFICATES =====\n";

    if (revokedSerialNumbers.empty())
    {
        cout << "No certificates have been revoked.\n";
        cout << "================================\n";
        return;
    }

    for (const string& serialNumber : revokedSerialNumbers)
    {
        cout << "Serial Number: " << serialNumber << '\n';
    }

    cout << "Total revoked: "
              << revokedSerialNumbers.size() << '\n';

    cout << "================================\n";
}
