require("dotenv").config();

const express = require("express");
const app = express();

const PORT = 3001;
const RENDER_URL = process.env.RENDER_URL;
const TOKEN = process.env.LOG_ACCESS_TOKEN;

app.get("/", (req, res) => {
    res.send(`
        <!DOCTYPE html>
        <html lang="id">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Virghi Security Dashboard</title>
        </head>
        <body>
            <h1>🔐 VIRGHI SECURITY</h1>
            <p>Dashboard lokal Virghi Learning</p>
            <h3>Aktivitas Server</h3>
            <pre id="logs">Memuat log...</pre>

            <script>
                async function ambilLog() {
                    try {
                        const response = await fetch("/api/logs");
                        const data = await response.json();
                        document.getElementById("logs").textContent =
                            JSON.stringify(data.logs || data, null, 2);
                    } catch {
                        document.getElementById("logs").textContent =
                            "Gagal mengambil log.";
                    }
                }

                ambilLog();
                setInterval(ambilLog, 10000);
            </script>
        </body>
        </html>
    `);
});

app.get("/api/logs", async (req, res) => {
    if (!RENDER_URL || !TOKEN) {
        return res.status(500).json({
            error: "RENDER_URL atau LOG_ACCESS_TOKEN belum diatur."
        });
    }

    try {
        const response = await fetch(
            RENDER_URL + "/internal/logs",
            {
                headers: {
                    Authorization: "Bearer " + TOKEN
                }
            }
        );

        const data = await response.json();
        res.status(response.status).json(data);
    } catch {
        res.status(502).json({
            error: "Tidak dapat menghubungi server Render."
        });
    }
});

app.listen(PORT, "127.0.0.1", () => {
    console.log("Dashboard lokal aktif di http://127.0.0.1:" + PORT);
});
