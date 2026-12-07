import CryptoKit
import Foundation
import LocalAuthentication
import Security

struct PilotError: LocalizedError {
    let errorDescription: String?
    init(_ message: String) { errorDescription = message }
}

enum DeviceKeys {
    #if os(watchOS)
    static let role = "watch"
    #else
    static let role = "phone"
    #endif

    static func message(_ operation: String, _ fields: [String]) -> Data {
        var result = Data()
        for field in ["agent-hub/pilot/v1/" + operation] + fields {
            let bytes = Data(field.utf8)
            var length = UInt32(bytes.count).bigEndian
            withUnsafeBytes(of: &length) { result.append(contentsOf: $0) }
            result.append(bytes)
        }
        return result
    }

    private static func query(_ purpose: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "mail-pilot.device-key.v1",
            kSecAttrAccount as String: purpose
        ]
    }

    static func key(_ purpose: String, create: Bool = false) throws -> SecureEnclave.P256.Signing.PrivateKey {
        let context = LAContext()
        #if os(iOS)
        context.localizedReason = "Authorize the reviewed pilot action"
        #endif
        let query = query(purpose)
        var lookup = query
        lookup[kSecReturnData as String] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(lookup as CFDictionary, &item)
        if status == errSecSuccess, let data = item as? Data {
            return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: data, authenticationContext: context)
        }
        guard status == errSecItemNotFound, create else {
            throw PilotError("Device key unavailable (\(status)).")
        }
        var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
        #if os(iOS)
        if purpose == "approve" { flags.insert(.biometryCurrentSet) }
        #endif
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, flags, &error) else {
            throw PilotError("Could not create device access control.")
        }
        let newKey = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access, authenticationContext: context)
        var add = query
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        add[kSecValueData as String] = newKey.dataRepresentation
        let saved = SecItemAdd(add as CFDictionary, nil)
        guard saved == errSecSuccess else { throw PilotError("Could not save device key (\(saved)).") }
        return newKey
    }

    static func enrollment(code: String) throws -> [String: String] {
        for purpose in ["read", "approve"] {
            let status = SecItemDelete(query(purpose) as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw PilotError("Could not remove the old device key (\(status)).")
            }
        }
        let reader = try key("read", create: true)
        let approver = try key("approve", create: true)
        let r = reader.publicKey.derRepresentation.base64EncodedString()
        let a = approver.publicKey.derRepresentation.base64EncodedString()
        let payload = message("enroll", [role, code, r, a])
        return ["role": role, "code": code, "read": r, "approve": a,
                "readSig": try reader.signature(for: payload).derRepresentation.base64EncodedString(),
                "approveSig": try approver.signature(for: payload).derRepresentation.base64EncodedString()]
    }

    static func fingerprint(_ spki: Data) -> String {
        let bytes = Array(SHA256.hash(data: spki).prefix(8))
        return stride(from: 0, to: bytes.count, by: 2).map {
            String(format: "%02x%02x", bytes[$0], bytes[$0 + 1])
        }.joined(separator: "-")
    }

    static func fingerprint(for purpose: String) throws -> String {
        fingerprint(try key(purpose).publicKey.derRepresentation)
    }

    static func signed(_ operation: String, request: MailRequest? = nil, pushToken: String? = nil) throws -> [String: String] {
        let time = String(Int(Date().timeIntervalSince1970))
        let nonce = UUID().uuidString.replacingOccurrences(of: "-", with: "")
        var fields = [role, time, nonce]
        var data = ["role": role, "time": time, "nonce": nonce]
        if let request {
            fields += [request.id, request.digest]
            data["id"] = request.id
            data["digest"] = request.digest
        }
        if let pushToken {
            fields.append(pushToken)
            data["token"] = pushToken
        }
        let signer = try key(operation == "approve" ? "approve" : "read")
        data["signature"] = try signer.signature(for: message(operation, fields)).derRepresentation.base64EncodedString()
        return data
    }
}

struct MailRequest: Decodable, Identifiable, Hashable {
    let id: String
    let digest: String
    let call: Data

    func verifiedText() throws -> String {
        let actual = SHA256.hash(data: call).map { String(format: "%02x", $0) }.joined()
        guard actual == digest, let raw = String(data: call, encoding: .utf8) else {
            throw PilotError("The call failed its integrity check.")
        }
        return raw.unicodeScalars.map { scalar -> String in
            let category = scalar.properties.generalCategory
            if scalar.properties.isDefaultIgnorableCodePoint || category == .control
                || category == .lineSeparator || category == .paragraphSeparator
                || (category == .spaceSeparator && scalar != " ") {
                return String(format: "\\u{%X}", scalar.value)
            }
            return String(scalar)
        }.joined()
    }

    var title: String {
        guard let object = try? JSONSerialization.jsonObject(with: call) as? [String: Any],
              let agent = object["agent"] as? String, let tool = object["tool"] as? String else { return "Review request" }
        return "\(agent) · \(tool)"
    }
}
