
#include "DetectionEngine.h"
#include <algorithm>
#include <cctype>
#include <string>
#include <vector>

using namespace std;

ScanResult DetectionEngine::analyzeURL(const string& url)
{
    ScanResult result{};
    result.valid = false;
    result.riskScore = 0;

    if (url.empty())
    {
        result.error = "Please enter a URL.";
        return result;
    }

    string address = url;

    // Reject spaces and control characters
    for (unsigned char c : address)
    {
        if (isspace(c) || iscntrl(c))
        {
            result.error = "URL must not contain spaces or control characters.";
            return result;
        }
    }

    transform(address.begin(), address.end(), address.begin(),
        [](unsigned char c) { return tolower(c); });

    // Validate HTTP or HTTPS scheme
    size_t schemeEnd = address.find("://");

    if (schemeEnd == string::npos ||
        (address.substr(0, schemeEnd) != "http" &&
            address.substr(0, schemeEnd) != "https"))
    {
        result.error = "URL must start with http:// or https://";
        return result;
    }

    // Extract website authority
    size_t start = schemeEnd + 3;
    size_t end = address.find_first_of("/?#", start);

    string authority = address.substr(start, end - start);

    if (authority.empty())
    {
        result.error = "Website address is missing.";
        return result;
    }

    // Detect user information before @
    size_t at = authority.rfind('@');

    if (at != string::npos)
    {
        if (at == 0 || at == authority.size() - 1)
        {
            result.error = "Invalid website address.";
            return result;
        }

        result.riskScore += 3;
        result.reasons.push_back(
            "URL contains an @ symbol in its website address.");

        authority = authority.substr(at + 1);
    }

    // IPv6 is not supported in this version
    if (authority.find('[') != string::npos ||
        authority.find(']') != string::npos)
    {
        result.error = "IPv6 addresses are not supported yet.";
        return result;
    }

    // Extract hostname and port
    size_t colon = authority.find(':');

    if (colon != string::npos &&
        authority.find(':', colon + 1) != string::npos)
    {
        result.error = "Invalid website address.";
        return result;
    }

    string host = authority.substr(0, colon);

    if (host.empty())
    {
        result.error = "Website domain is missing.";
        return result;
    }

    // Validate port
    if (colon != string::npos)
    {
        string port = authority.substr(colon + 1);

        if (port.empty() ||
            !all_of(port.begin(), port.end(),
                [](unsigned char c) { return isdigit(c); }))
        {
            result.error = "Invalid port number.";
            return result;
        }

        try
        {
            unsigned long portNumber = stoul(port);

            if (portNumber < 1 || portNumber > 65535)
            {
                result.error = "Port must be between 1 and 65535.";
                return result;
            }
        }
        catch (...)
        {
            result.error = "Invalid port number.";
            return result;
        }
    }

    if (host.back() == '.')
        host.pop_back();

    if (host.empty() || host.size() > 253)
    {
        result.error = "Invalid domain name.";
        return result;
    }

    // Check whether hostname is an IPv4 address
    bool numericHost = all_of(host.begin(), host.end(),
        [](unsigned char c) { return isdigit(c) || c == '.'; });

    bool isIP = false;

    if (numericHost)
    {
        int parts = 0;
        size_t pos = 0;
        bool validIP = true;

        while (pos < host.size())
        {
            size_t dot = host.find('.', pos);
            string part = host.substr(pos, dot - pos);

            if (part.empty() || part.size() > 3)
            {
                validIP = false;
                break;
            }

            int number = stoi(part);

            if (number > 255)
            {
                validIP = false;
                break;
            }

            parts++;

            if (dot == string::npos)
                break;

            pos = dot + 1;
        }

        if (parts != 4 || !validIP)
        {
            result.error = "Invalid IP address.";
            return result;
        }

        isIP = true;
    }
    else
    {
        // Validate domain labels
        if (host.find('.') == string::npos)
        {
            result.error = "Please enter a valid domain name.";
            return result;
        }

        size_t pos = 0;
        string lastLabel;

        while (pos < host.size())
        {
            size_t dot = host.find('.', pos);
            string label = host.substr(pos, dot - pos);

            if (label.empty() || label.size() > 63 ||
                label.front() == '-' || label.back() == '-')
            {
                result.error = "Invalid domain format.";
                return result;
            }

            for (unsigned char c : label)
            {
                if (!isalnum(c) && c != '-')
                {
                    result.error = "Invalid characters in domain.";
                    return result;
                }
            }

            lastLabel = label;

            if (dot == string::npos)
                break;

            pos = dot + 1;
        }

        if (lastLabel.size() < 2)
        {
            result.error = "Invalid domain extension.";
            return result;
        }
    }

    result.valid = true;

    // 1. IP address instead of domain
    if (isIP)
    {
        result.riskScore += 3;
        result.reasons.push_back(
            "Website uses an IP address instead of a domain name.");
    }

    // 2. Suspicious keywords
    vector<string> keywords = {
        "login", "verify", "account", "password",
        "banking", "secure", "update", "signin",
        "confirm", "wallet"
    };

    int keywordMatches = 0;

    for (const string& word : keywords)
    {
        if (host.find(word) != string::npos)
        {
            result.riskScore++;
            result.reasons.push_back(
                "URL contains a potentially suspicious keyword: " + word);

            keywordMatches++;

            if (keywordMatches >= 4)
                break;
        }
    }
    // 3. Known URL shorteners
    vector<string> shorteners = {
        "bit.ly", "tinyurl.com", "t.co",
        "is.gd", "cutt.ly", "rebrand.ly"
    };

    for (const string& domain : shorteners)
    {
        if (host == domain ||
            (host.size() > domain.size() &&
                host.compare(host.size() - domain.size(),
                    domain.size(), domain) == 0 &&
                host[host.size() - domain.size() - 1] == '.'))
        {
            result.riskScore += 2;
            result.reasons.push_back(
                "Website uses a known URL shortening service.");
            break;
        }
    }

    // 4. Punycode domain
    if (host.find("xn--") != string::npos)
    {
        result.riskScore += 2;
        result.reasons.push_back(
            "Domain contains encoded international characters (punycode).");
    }

    // 5. Excessive subdomains
    int dots = count(host.begin(), host.end(), '.');

    if (!isIP && dots >= 3)
    {
        result.riskScore += 2;
        result.reasons.push_back(
            "Domain contains an unusually large number of subdomains.");
    }

    // 6. Multiple hyphens
    int hyphens = count(host.begin(), host.end(), '-');

    if (hyphens >= 3)
    {
        result.riskScore++;
        result.reasons.push_back(
            "Domain contains multiple hyphens.");
    }

    // 7. HTTP instead of HTTPS
    if (schemeEnd == 4)
    {
        result.riskScore++;
        result.reasons.push_back(
            "Website does not use HTTPS encryption.");
    }

    // 8. Unusually long URL
    if (address.length() > 100)
    {
        result.riskScore++;
        result.reasons.push_back(
            "URL is unusually long.");
    }

    // 9. Suspicious external redirect parameters
    vector<string> redirectParams = {
        "redirect=", "url=", "return=", "next=", "continue="
    };

    for (const string& param : redirectParams)
    {
        size_t position = address.find(param);

        if (position != string::npos)
        {
            string value = address.substr(position + param.length());

            if (value.find("http") != string::npos ||
                value.find("%2f%2f") != string::npos)
            {
                result.riskScore += 2;
                result.reasons.push_back(
                    "URL contains a potentially suspicious external redirect.");
                break;
            }
        }
    }

    // 10. Excessive URL encoding
    int encodedChars = count(address.begin(), address.end(), '%');

    if (encodedChars >= 5)
    {
        result.riskScore++;
        result.reasons.push_back(
            "URL contains excessive encoded characters.");
    }
    // 11. Suspicious executable file extensions
    vector<string> dangerousExtensions = {
        ".exe", ".scr", ".bat", ".cmd",
        ".msi", ".js", ".vbs", ".ps1"
    };

    for (const string& extension : dangerousExtensions)
    {
        if (address.find(extension) != string::npos)
        {
            result.riskScore += 2;
            result.reasons.push_back(
                "URL contains a potentially dangerous executable file extension.");
            break;
        }
    }
    // Final classification
    if (result.riskScore >= 5)
        result.verdict = "Phishing";
    else if (result.riskScore >= 2)
        result.verdict = "Suspicious";
    else
        result.verdict = "Likely Safe";

    if (result.reasons.empty())
    {
        result.reasons.push_back(
            "No suspicious indicators were detected by these checks.");
    }

    return result;
}
