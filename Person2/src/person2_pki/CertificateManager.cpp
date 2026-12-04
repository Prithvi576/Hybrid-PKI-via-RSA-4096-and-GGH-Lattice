#include "CertificateManager.h"
#include <iostream>

using namespace std;

CertificateManager::CertificateManager()
    : subject(), issuer(), serialNumber()
{
}

void CertificateManager::setCertificateInfo(
    const string& subjectValue,
    const string& issuerValue,
    const string& serialNumberValue)
{
    subject = subjectValue;
    issuer = issuerValue;
    serialNumber = serialNumberValue;
}

void CertificateManager::displayCertificateInfo() const
{
    cout << "----- Certificate Information -----\n"
              << "Subject      : " << subject << '\n'
              << "Issuer       : " << issuer << '\n'
              << "Serial Number: " << serialNumber << '\n'
              << "-----------------------------------\n";
}

bool CertificateManager::validateCertificate() const
{
    return !subject.empty() && !issuer.empty() && !serialNumber.empty();
}

string CertificateManager::getCertificateSummary() const
{
    return "Subject: " + subject +
           "\nIssuer: " + issuer +
           "\nSerial Number: " + serialNumber;
}

const string& CertificateManager::getSubject() const
{
    return subject;
}

const string& CertificateManager::getIssuer() const
{
    return issuer;
}

const string& CertificateManager::getSerialNumber() const
{
    return serialNumber;
}
