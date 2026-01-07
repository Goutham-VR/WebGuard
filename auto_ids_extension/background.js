let lastTriggered = 0;

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {

    if (changeInfo.status === "complete" && tab.url) {

        // Skip chrome internal pages
        if (tab.url.startsWith("chrome://")) return;

        const now = Date.now();
        if (now - lastTriggered < 5000) return;
        lastTriggered = now;

        fetch("http://127.0.0.1:8000/User/api/nslkdd/trigger/", {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "X-IDS-KEY": "webguard-local"
            },
            body: JSON.stringify({ url: tab.url })
        })
        .then(res => res.json())
        .then(data => {
            console.log("IDS Result:", data);

            if (data.prediction === "Malicious") {

                chrome.notifications.create({
                    type: "basic",
                    iconUrl: "icon.png",
                    title: "🚨 Intrusion Detected",
                    message:
                        `Status: MALICIOUS\n` +
                        `Confidence: ${(data.probability * 100).toFixed(1)}%\n` +
                        `URL: ${(data.url * 100).toFixed(1)}%`
                });
            } else if (data.prediction === "Suspicious") {

                chrome.notifications.create({
                    type: "basic",
                    iconUrl: "icon.png",
                    title: "⚠️ Suspicious Activity",
                    message:
                        `Status: SUSPICIOUS\n` +
                        `Confidence: ${(data.probability * 100).toFixed(1)}%\n` +
                        `URL: ${(data.url * 100).toFixed(1)}%`
                });

            }
            else if (data.prediction === "Zero-Day Malicious Attack") {

                chrome.notifications.create({
                    type: "basic",
                    iconUrl: "icon.png",
                    title: "⚠️ Zero-Day Malicious Activity",
                    message:
                        `Status: Zero-Day Malicious Attack\n` +
                        `Confidence: ${(data.probability * 100).toFixed(1)}%\n` +
                        `URL: ${(data.url * 100).toFixed(1)}%`
                });

            }

        })
        .catch(err => console.error(err));
    }
});
