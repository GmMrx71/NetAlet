import SwiftUI
import Network

@main struct NetAletApp: App {
    var body: some Scene {
        WindowGroup {
            TabView {
                Tool(title: "Domen → IP", hint: "example.com", run: Net.dns)
                    .tabItem { Label("IP tap", systemImage: "globe") }
                Tool(title: "IP məlumatı", hint: "8.8.8.8", run: Net.info)
                    .tabItem { Label("Haradır", systemImage: "map") }
                Tool(title: "Açıq portlar", hint: "IP və ya domen", needsPermission: true, run: Net.ports)
                    .tabItem { Label("Portlar", systemImage: "network") }
                Tool(title: "Boşluq yoxlaması", hint: "example.com", run: Net.audit)
                    .tabItem { Label("Boşluqlar", systemImage: "shield") }
            }
        }
    }
}

struct Tool: View {
    let title: String
    let hint: String
    var needsPermission = false
    let run: (String) async -> String
    @State private var input = ""
    @State private var output = ""
    @State private var busy = false
    @State private var allowed = false

    var body: some View {
        NavigationStack {
            Form {
                TextField(hint, text: $input)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                if needsPermission {
                    Toggle("Bu mənimdir və ya icazəm var", isOn: $allowed)
                }
                Button(busy ? "Yoxlanılır..." : "Yoxla") {
                    busy = true
                    output = ""
                    let host = Net.clean(input)
                    Task {
                        output = await run(host)
                        busy = false
                    }
                }
                .disabled(busy || input.isEmpty || (needsPermission && !allowed))
                if !output.isEmpty {
                    Text(output)
                        .font(.system(.footnote, design: .monospaced))
                        .textSelection(.enabled)
                }
            }
            .navigationTitle(title)
        }
    }
}

enum Net {
    static func clean(_ s: String) -> String {
        var t = s.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if let r = t.range(of: "://") { t = String(t[r.upperBound...]) }
        return String(t.split(separator: "/").first ?? "")
    }

    static func dns(_ host: String) async -> String {
        var hints = addrinfo()
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0 else { return "Tapılmadı" }
        defer { freeaddrinfo(res) }
        var list: [String] = []
        var p = res
        while let a = p {
            var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            getnameinfo(a.pointee.ai_addr, a.pointee.ai_addrlen, &buf, socklen_t(buf.count), nil, 0, NI_NUMERICHOST)
            let ip = String(cString: buf)
            if !list.contains(ip) { list.append(ip) }
            p = a.pointee.ai_next
        }
        return list.joined(separator: "\n")
    }

    static func json(_ url: String) async -> [String: Any]? {
        guard let u = URL(string: url),
              let (d, _) = try? await URLSession.shared.data(from: u) else { return nil }
        return try? JSONSerialization.jsonObject(with: d) as? [String: Any]
    }

    static func info(_ ip: String) async -> String {
        guard let j = await json("https://ipwho.is/\(ip)"), j["success"] as? Bool == true else {
            return "Məlumat tapılmadı. Düzgün IP yaz."
        }
        let c = j["connection"] as? [String: Any] ?? [:]
        return """
        Ölkə: \(j["country"] ?? "-")
        Şəhər (təxmini): \(j["city"] ?? "-")
        Provayder: \(c["isp"] ?? "-")
        Təşkilat: \(c["org"] ?? "-")
        ASN: \(c["asn"] ?? "-")
        """
    }

    static func isOpen(_ host: String, _ port: UInt16) async -> Bool {
        await withCheckedContinuation { cont in
            let q = DispatchQueue(label: "port")
            let c = NWConnection(host: NWEndpoint.Host(host), port: NWEndpoint.Port(rawValue: port)!, using: .tcp)
            var done = false
            func finish(_ v: Bool) {
                if done { return }
                done = true
                c.cancel()
                cont.resume(returning: v)
            }
            c.stateUpdateHandler = { s in
                switch s {
                case .ready: finish(true)
                case .failed: finish(false)
                default: break
                }
            }
            c.start(queue: q)
            q.asyncAfter(deadline: .now() + 2) { finish(false) }
        }
    }

    static func ports(_ host: String) async -> String {
        let list: [(UInt16, String)] = [(21,"FTP"),(22,"SSH"),(23,"Telnet"),(25,"SMTP"),(53,"DNS"),(80,"HTTP"),(110,"POP3"),(143,"IMAP"),(443,"HTTPS"),(445,"SMB"),(3306,"MySQL"),(3389,"RDP"),(5432,"PostgreSQL"),(8080,"HTTP-alt")]
        var open: [String] = []
        for (p, name) in list {
            if await isOpen(host, p) { open.append("\(p)  \(name)") }
        }
        return open.isEmpty ? "Yoxlanan portlarda açıq tapılmadı" : "Açıq portlar:\n" + open.joined(separator: "\n")
    }

    static func txt(_ name: String) async -> [String]? {
        guard let j = await json("https://dns.google/resolve?name=\(name)&type=TXT") else { return nil }
        return (j["Answer"] as? [[String: Any]] ?? []).compactMap { $0["data"] as? String }
    }

    static func audit(_ host: String) async -> String {
        var out: [String] = []
        if let u = URL(string: "https://\(host)"),
           let (_, r) = try? await URLSession.shared.data(from: u),
           let h = r as? HTTPURLResponse {
            out.append("✅ HTTPS işləyir")
            for name in ["Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"] {
                out.append((h.value(forHTTPHeaderField: name) == nil ? "⚠️ Yoxdur: " : "✅ ") + name)
            }
            if let s = h.value(forHTTPHeaderField: "Server") { out.append("ℹ️ Server açıqlanır: \(s)") }
        } else {
            out.append("❌ HTTPS qoşulmadı (sertifikat və ya sayt problemi)")
        }
        if let u = URL(string: "http://\(host)"),
           let (_, r) = try? await URLSession.shared.data(from: u) {
            out.append(r.url?.scheme == "https" ? "✅ HTTP → HTTPS yönləndirir" : "⚠️ HTTP şifrəsiz açılır")
        }
        for (label, name, key) in [("SPF", host, "v=spf1"), ("DMARC", "_dmarc.\(host)", "v=DMARC1")] {
            if let t = await txt(name) {
                out.append(t.contains { $0.contains(key) } ? "✅ \(label) var" : "⚠️ \(label) yoxdur")
            }
        }
        return out.joined(separator: "\n")
    }
}
