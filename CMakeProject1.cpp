
#include <iostream>
#include <fstream>
#include <sstream>
#include "crow.h"
#include "DetectionEngine.h"

using namespace std;

int main()
{
    crow::SimpleApp app;
    DetectionEngine engine;

    // Display website
    CROW_ROUTE(app, "/")([]()
        {
            ifstream file("static/index.html");

            if (!file.is_open())
                return crow::response(404, "Website file not found!");

            stringstream buffer;
            buffer << file.rdbuf();

            crow::response response(buffer.str());
            response.set_header("Content-Type", "text/html");
            return response;
        });

    // Receive URL and analyze it
    CROW_ROUTE(app, "/scan").methods(crow::HTTPMethod::Post)
        ([&engine](const crow::request& req)
            {
                auto data = crow::json::load(req.body);

                if (!data || !data.has("url"))
                    return crow::response(400, "Invalid request.");

                string url = data["url"].s();

                ScanResult result = engine.analyzeURL(url);

                crow::json::wvalue output;

                output["valid"] = result.valid;
                output["verdict"] = result.verdict;
                output["riskScore"] = result.riskScore;
                output["error"] = result.error;
                output["reasons"] = result.reasons;

                return crow::response(output);
            });

    cout << "PDS Server starting..." << endl;
    cout << "Open http://localhost:18080 in your browser." << endl;

    app.port(18080).bindaddr("127.0.0.1").multithreaded().run();

    return 0;
}
