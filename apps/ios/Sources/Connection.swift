import CryptoKit
import Foundation
import Security
import WatchConnectivity

struct Invitation: Decodable {
    let endpoint: URL
    let pin: String
    let phone: String?
    let watch: String?
    static func load() throws -> Self {
        let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let file = documents.appendingPathComponent("pair.json")
        return try JSONDecoder().decode(Self.self, from: Data(contentsOf: file))
    }
}

// An operator-provided invitation pins the exact certificate and origin.
final class PinnedSession: NSObject, URLSessionDelegate, URLSessionTaskDelegate, @unchecked Sendable {
    let endpoint: URL
    let pin: String
    private let lock = NSLock()
    private var trustStatus = "No server certificate challenge received."
    private func report(_ message: String) {
        lock.withLock { trustStatus = message }
    }
    func diagnosis(_ error: Error) -> PilotError {
        var codes: [String] = []
        var cause: NSError? = error as NSError
        while let e = cause, codes.count < 4 {
            codes.append("\(e.domain) \(e.code)")
            if let stream = e.userInfo["_kCFStreamErrorCodeKey"] as? Int {
                codes.append("TLS \(stream)")
            }
            cause = e.userInfo[NSUnderlyingErrorKey] as? NSError
        }
        let trust = lock.withLock { trustStatus }
        return PilotError("Connection to the approval server failed. \(trust) \(codes.joined(separator: ", ")).")
    }
    init(_ invitation: Invitation) throws {
        guard invitation.endpoint.scheme == "https", invitation.endpoint.host != nil else {
            throw PilotError("Invalid pairing origin.")
        }
        endpoint = invitation.endpoint
        pin = invitation.pin
    }
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              challenge.protectionSpace.host == endpoint.host,
              challenge.protectionSpace.port == (endpoint.port ?? 443),
              let trust = challenge.protectionSpace.serverTrust,
              let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              let leaf = chain.first else {
            report("Unexpected server, port, or certificate challenge.")
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        let fingerprint = SHA256.hash(data: SecCertificateCopyData(leaf) as Data).map { String(format: "%02x", $0) }.joined()
        guard fingerprint == pin else {
            report("Certificate does not match the enrollment invitation.")
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        var trustError: CFError?
        guard
              SecTrustSetAnchorCertificates(trust, [leaf] as CFArray) == errSecSuccess,
              SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
              SecTrustEvaluateWithError(trust, &trustError) else {
            report("Pinned certificate failed Apple trust evaluation (\(trustError.map { CFErrorGetCode($0) } ?? 0)).")
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        report("Pinned certificate and server identity verified.")
        completionHandler(.useCredential, URLCredential(trust: trust))
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

final class Connection: NSObject, WCSessionDelegate, @unchecked Sendable {
    static let shared = Connection()
    func start() {
        if WCSession.isSupported() {
            let session = WCSession.default
            session.delegate = self
            session.activate()
        }
    }
    func session(_ session: WCSession, activationDidCompleteWith activationState: WCSessionActivationState, error: Error?) {}
    #if os(iOS)
    func sessionDidBecomeInactive(_ session: WCSession) {}
    func sessionDidDeactivate(_ session: WCSession) { session.activate() }

    func session(_ session: WCSession, didReceiveMessage message: [String: Any],
                 replyHandler: @escaping ([String: Any]) -> Void) {
        Task {
            do {
                let invitation = try Invitation.load()
                guard let op = message["op"] as? String else { throw PilotError("Missing operation.") }
                if op == "invitation" {
                    guard let code = invitation.watch else { throw PilotError("Request a Watch invitation on the approval server.") }
                    replyHandler(["code": code])
                    return
                }
                guard let data = message["data"] as? [String: String], data["role"] == "watch" else {
                    throw PilotError("Invalid Watch request.")
                }
                replyHandler(["result": try await post(op, data)])
            } catch { replyHandler(["error": error.localizedDescription]) }
        }
    }

    #endif

    private func exchange(_ op: String, _ data: [String: String]) async throws -> (Data, Int) {
        guard ["pending", "enroll", "approve", "deny", "push-token"].contains(op) else { throw PilotError("Unknown operation.") }
        let transport = try PinnedSession(Invitation.load())
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 12
        let session = URLSession(configuration: config, delegate: transport, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        var req = URLRequest(url: transport.endpoint.appendingPathComponent("approvals").appendingPathComponent(op))
        req.httpMethod = "POST"
        req.httpBody = try JSONEncoder().encode(data)
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        do {
            let (bytes, response) = try await session.data(for: req)
            return (bytes, (response as? HTTPURLResponse)?.statusCode ?? 0)
        } catch { throw transport.diagnosis(error) }
    }

    func checkEnrollmentConnection() async throws {
        // Exercise the actual enrollment path before asking for biometrics.
        let (data, status) = try await exchange("enroll", [:])
        let reply = try? JSONDecoder().decode([String: String].self, from: data)
        guard status == 403, reply?["error"] == "request rejected" else {
            throw PilotError("Unexpected enrollment endpoint response (HTTP \(status)).")
        }
    }

    private func postPinned(_ op: String, _ data: [String: String]) async throws -> Data {
        let (bytes, status) = try await exchange(op, data)
        guard status == 200 else {
            throw PilotError("The approval server rejected the request. Refresh the list or renew the invitation.")
        }
        return bytes
    }
    #if os(watchOS)
    private func relay(_ message: [String: Any]) async throws -> [String: Any] {
        let session = WCSession.default
        guard session.activationState == .activated else { throw PilotError("Watch link is starting. Try again.") }
        return try await withCheckedThrowingContinuation { continuation in
            session.sendMessage(message, replyHandler: { reply in
                if let message = reply["error"] as? String {
                    continuation.resume(throwing: PilotError(message))
                } else { continuation.resume(returning: reply) }
            }, errorHandler: { continuation.resume(throwing: $0) })
        }
    }
    #endif
    func post(_ op: String, _ data: [String: String]) async throws -> Data {
        #if os(watchOS)
        // A Watch enrolled with an older pilot may still use the phone relay.
        let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        if !FileManager.default.fileExists(atPath: documents.appendingPathComponent("pair.json").path) {
            return try await postViaPhone(op, data)
        }
        #endif
        return try await postPinned(op, data)
    }

    #if os(watchOS)
    private func postViaPhone(_ op: String, _ data: [String: String]) async throws -> Data {
        let reply = try await relay(["op": op, "data": data])
        guard let result = reply["result"] as? Data else { throw PilotError("Missing response.") }
        return result
    }
    #endif

    func enroll() async throws {
        #if os(iOS)
        guard let code = try Invitation.load().phone else { throw PilotError("Request an iPhone invitation on the approval server.") }
        #else
        let code: String
        if let localCode = try? Invitation.load().watch {
            code = localCode
        } else {
            let invitation = try await relay(["op": "invitation"])
            guard let watchCode = invitation["code"] as? String else { throw PilotError("Watch pairing code unavailable.") }
            code = watchCode
        }
        #endif
        _ = try await post("enroll", DeviceKeys.enrollment(code: code))
    }
}
