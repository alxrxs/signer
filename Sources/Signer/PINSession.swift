import Foundation
import LocalAuthentication
import Security
import SignerCore

/// Keeps the token's authenticated key open for a limited time, so macOS does not ask for the PIN at
/// every signature. The PIN itself is never seen or stored here: only the key reference and the
/// authentication context macOS unlocked. A token that insists on a PIN per signature still asks.
///
/// The session ends `lifetime` after the PIN was entered (later signatures do not extend it), when a
/// token is removed, when signing fails or is cancelled, on `end()`, and when the app quits.
final class PINSession: @unchecked Sendable {  // every access to `entry` holds `lock`
    static let shared = PINSession()
    static let lifetime: TimeInterval = 30 * 60

    private struct Entry {
        let certificateID: Data
        let key: SecKey
        let context: LAContext
        /// nil until the first signature succeeds (the PIN has not been accepted yet).
        var expires: Date?
    }

    private let lock = NSLock()
    private var entry: Entry?

    /// When the open session ends, or nil if the next signature needs the PIN.
    var expires: Date? {
        lock.withLock {
            guard let expires = entry?.expires, expires > .now else { return nil }
            return expires
        }
    }

    func isOpen(for certificate: Certificate) -> Bool {
        lock.withLock {
            guard let entry, entry.certificateID == certificate.id, let expires = entry.expires else { return false }
            return expires > .now
        }
    }

    /// The open key for `certificate`, or a fresh one that makes macOS ask for the PIN.
    func key(for certificate: Certificate, reason: String) throws -> SecKey {
        let open: SecKey? = lock.withLock {
            guard let entry, entry.certificateID == certificate.id,
                  let expires = entry.expires, expires > .now else { return nil }
            return entry.key
        }
        if let open { return open }
        end()
        let context = LAContext()
        context.localizedReason = reason
        let key = try Keychain.privateKey(for: certificate, context: context)
        lock.withLock { entry = Entry(certificateID: certificate.id, key: key, context: context, expires: nil) }
        return key
    }

    /// The token signed with `key`: the PIN was accepted, so the session's time starts (once).
    func signed(with key: SecKey) {
        lock.withLock {
            guard let current = entry, current.key === key, current.expires == nil else { return }
            entry?.expires = Date.now.addingTimeInterval(Self.lifetime)
        }
    }

    /// Forgets the key and closes the authentication, so the next signature asks for the PIN.
    func end() {
        let old: Entry? = lock.withLock {
            defer { entry = nil }
            return entry
        }
        old?.context.invalidate()
    }
}
