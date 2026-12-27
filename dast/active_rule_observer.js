// Read the same Active Scan views as the ZAP API without opening a listener.
(() => {
    try {
        const Control = Java.type("org.parosproxy.paros.control.Control");
        const Extension = Java.type("org.zaproxy.zap.extension.ascan.ExtensionActiveScan");
        const ActiveScanAPI = Java.type("org.zaproxy.zap.extension.ascan.ActiveScanAPI");
        const JSONObject = Java.type("net.sf.json.JSONObject");
        const Files = Java.type("java.nio.file.Files");
        const Paths = Java.type("java.nio.file.Paths");
        const extension = Control.getSingleton().getExtensionLoader().getExtension(Extension.class);
        const api = new ActiveScanAPI(extension);
        const policy = __POLICY_JSON__;
        const evidence = {scanners: [], scans: []};

        function view(name, parameters) {
            const params = new JSONObject();
            for (const [key, value] of Object.entries(parameters)) params.put(key, value);
            return api.handleApiView(name, params).getItems();
        }

        function* entries(items) {
            for (let index = 0; index < items.size(); index++) yield items.get(index);
        }

        if (policy !== null) {
            try {
                const scanners = view("scanners", policy ? {scanPolicyName: policy} : {});
                for (const scanner of entries(scanners)) {
                    const rule = scanner.toJSON();
                    evidence.scanners.push({id: String(rule.getString("id")), enabled: String(rule.getString("enabled")),
                                            name: String(rule.optString("name", ""))});
                }
            } catch (_) {
                evidence.scanners = [];
            }
        }

        let scans;
        try {
            scans = entries(view("scans", {}));
        } catch (_) {
            scans = [];
        }
        for (const scan of scans) {
            try {
                const id = String(scan.toJSON().getString("id"));
                const items = view("scanProgress", {scanId: id});
                const hosts = [];
                // ZAP returns adjacent host ID and HostProcess entries.
                for (let index = 0; index + 1 < items.size(); index++) {
                    const host = items.get(index);
                    const group = items.get(index + 1);
                    if (String(host.getName()) !== "id" || String(group.getName()) !== "HostProcess") continue;
                    const rules = [];
                    for (const plugin of entries(group.getItems())) {
                        if (String(plugin.getName()) !== "Plugin") continue;
                        const rule = {};
                        for (const field of entries(plugin.getItems())) {
                            const key = String(field.getName());
                            if (["id", "name", "status", "timeInMs", "reqCount", "alertCount"].includes(key)) {
                                rule[key] = String(field.getValue());
                            }
                        }
                        rules.push(rule);
                    }
                    hosts.push({host: String(host.getValue()), rules});
                    index++;
                }
                evidence.scans.push({id, hosts});
            } catch (_) {
                // A scan without an available progress view supplies no evidence.
            }
        }
        Files.writeString(Paths.get("/zap/wrk/active-rule-evidence.json"), JSON.stringify(evidence));
    } catch (_) {
        // Optional telemetry must not affect the original scan result.
    }
})();
