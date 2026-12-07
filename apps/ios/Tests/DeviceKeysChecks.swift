import CryptoKit
import Foundation

@main
enum DeviceKeysChecks {
    static func main() throws {
        // P-256 generator point in SPKI DER, also checked by the hub tests.
        let spki = Data(base64Encoded:
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9Q=="
        )!
        precondition(DeviceKeys.fingerprint(spki) == "5cd2-52fb-0ce8-9324")

        let raw = #"{"subject":"ordinary space "# + "\u{2028}\u{2029}\u{2003}\u{00A0}\u{200B}" + #""}"#
        let call = Data(raw.utf8)
        let digest = SHA256.hash(data: call).map { String(format: "%02x", $0) }.joined()
        let request = MailRequest(id: "fixture", digest: digest, call: call)
        let text = try request.verifiedText()
        precondition(text == #"{"subject":"ordinary space \u{2028}\u{2029}\u{2003}\u{A0}\u{200B}"}"#)
    }
}
