import SwiftUI
import UserNotifications
#if os(iOS)
import UIKit
#else
import WatchKit
#endif

@MainActor
final class Requests: ObservableObject {
    static let shared = Requests()
    @Published var items: [MailRequest] = []
    @Published var selected: MailRequest?
    @Published var status = ""
    @Published var busy = false
    @Published var paired = UserDefaults.standard.bool(forKey: "enrolled")
    @Published var keyFingerprints: [String: String] = [:]
    let link = Connection.shared
    private var nextRead = 0
    private var lastAppliedRead = 0
    private var pendingReview: (id: String, digest: String, firstRead: Int)?

    func perform(_ operation: () async throws -> Void) async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        do { try await operation() } catch { status = error.localizedDescription }
    }
    #if os(iOS)
    @Published var pushStatus = ""
    func registerForPush() async {
        guard paired else { return }
        do {
            let allowed = try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound])
            guard allowed else {
                pushStatus = "Enable Agent Hub Pilot notifications in Settings to get approval alerts."
                return
            }
            UIApplication.shared.registerForRemoteNotifications()
        } catch { pushStatus = error.localizedDescription }
    }
    func publishToken(_ token: Data) async {
        let hex = token.map { String(format: "%02x", $0) }.joined()
        do {
            _ = try await link.post("push-token", DeviceKeys.signed("push-token", pushToken: hex))
            pushStatus = "Remote approval alerts registered."
        } catch { pushStatus = "Push registration: " + error.localizedDescription }
    }
    func checkConnection() async {
        do {
            try await link.checkEnrollmentConnection()
            status = "Server verified. Ready to enroll."
        } catch { status = error.localizedDescription }
        // The operator can check transport from this device without a Face ID prompt.
        if let directory = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first {
            let report = "\(Date().ISO8601Format()) \(status)\n"
            try? report.write(to: directory.appendingPathComponent("connection-status.txt"), atomically: true, encoding: .utf8)
        }
    }
    #endif
    func enroll() async throws {
        try await link.enroll()
        paired = true
        UserDefaults.standard.set(true, forKey: "enrolled")
        loadKeyFingerprints()
        #if os(iOS)
        await registerForPush()
        #endif
        try await refresh()
        status = "Enrolled on the approval server."
    }

    func loadKeyFingerprints() {
        for purpose in ["read", "approve"] {
            keyFingerprints[purpose] = try? DeviceKeys.fingerprint(for: purpose)
        }
    }
    func refresh() async throws {
        #if os(watchOS)
        do {
            try await loadPending()
            recordReadStatus("Fetched " + String(items.count) + " pending requests.")
        } catch {
            if !Task.isCancelled { recordReadStatus(error.localizedDescription) }
            throw error
        }
        #else
        try await loadPending()
        #endif
    }

    func refreshAutomatically() async {
        let appliedRead = lastAppliedRead
        do { try await refresh() } catch {
            if !Task.isCancelled, lastAppliedRead == appliedRead { status = error.localizedDescription }
        }
    }

    #if os(watchOS)
    private func recordReadStatus(_ message: String) {
        let directory = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let text = Date().ISO8601Format() + " " + message
        try? text.write(to: directory.appendingPathComponent("watch-read-status.txt"), atomically: true, encoding: .utf8)
    }
    #endif

    private func loadPending() async throws {
        struct Listing: Decodable { let pending: [MailRequest] }
        try Task.checkCancellation()
        nextRead += 1
        let read = nextRead
        let data = try await link.post("pending", DeviceKeys.signed("pending"))
        try Task.checkCancellation()
        let pending = try JSONDecoder().decode(Listing.self, from: data).pending
        for item in pending { _ = try item.verifiedText() }
        guard read > lastAppliedRead else { return }
        lastAppliedRead = read
        items = pending
        if let selected, !items.contains(selected) { self.selected = nil }
        openPendingReview()
        // Require a listing requested since the tap before reporting the item gone.
        if let review = pendingReview, read >= review.firstRead {
            pendingReview = nil
            status = "This request is no longer pending."
        }
    }
    func decide(_ action: String, _ item: MailRequest) async throws {
        _ = try item.verifiedText()
        let data = try await link.post(action, DeviceKeys.signed(action, request: item))
        struct Receipt: Decodable { let outcome: String }
        let receipt = try JSONDecoder().decode(Receipt.self, from: data)
        // A listing already in flight can still contain this completed request.
        lastAppliedRead = nextRead
        selected = nil
        items.removeAll { $0.id == item.id }
        status = "\(item.title): \(receipt.outcome)"
    }
    func stage() async throws {
        try await refresh()
        guard !items.isEmpty else { throw PilotError("There are no pending requests.") }
        let center = UNUserNotificationCenter.current()
        guard try await center.requestAuthorization(options: [.alert, .sound]) else {
            throw PilotError("Enable Agent Hub Pilot notifications in Settings.")
        }
        for (i, item) in items.enumerated() {
            let content = UNMutableNotificationContent()
            content.title = item.title
            content.body = "Review the pending dummy-mail action."
            content.categoryIdentifier = "MAIL_DECISION"
            content.userInfo = ["id": item.id, "digest": item.digest]
            content.sound = .default
            let trigger = UNTimeIntervalNotificationTrigger(timeInterval: Double(20 + i * 35), repeats: false)
            try await center.add(UNNotificationRequest(identifier: item.id, content: content, trigger: trigger))
        }
        status = "Notifications scheduled. Lock the iPhone now."
    }
    private func openPendingReview() {
        guard let review = pendingReview,
              let item = items.first(where: { $0.id == review.id && $0.digest == review.digest }) else { return }
        pendingReview = nil
        status = ""
        selected = item
    }

    func openNotification(id: String, digest: String, deny: Bool) async {
        if !deny {
            let firstRead = nextRead + 1
            pendingReview = (id, digest, firstRead)
            openPendingReview()
            guard pendingReview != nil else { return }
            do { try await refresh() } catch {
                if !Task.isCancelled, pendingReview?.firstRead == firstRead { status = error.localizedDescription }
            }
            return
        }

        pendingReview = nil
        do {
            if !items.contains(where: { $0.id == id && $0.digest == digest }) {
                try await refresh()
            }
            guard let item = items.first(where: { $0.id == id && $0.digest == digest }) else {
                throw PilotError("This request is no longer pending.")
            }
            try await decide("deny", item)
        } catch { status = error.localizedDescription }
    }
}

final class Notifications: NSObject, UNUserNotificationCenterDelegate, @unchecked Sendable {
    static let shared = Notifications()
    func start() {
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        let review = UNNotificationAction(identifier: "REVIEW", title: "Review to approve", options: [.foreground, .authenticationRequired])
        let deny = UNNotificationAction(identifier: "DENY", title: "Deny", options: [.foreground, .authenticationRequired, .destructive])
        center.setNotificationCategories([UNNotificationCategory(identifier: "MAIL_DECISION", actions: [review, deny], intentIdentifiers: [])])
    }
    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        if notification.request.content.categoryIdentifier == "MAIL_DECISION" {
            Task { @MainActor in
                let model = Requests.shared
                guard model.paired else { return }
                await model.refreshAutomatically()
            }
        }
        return [.banner, .list, .sound]
    }
    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        let info = response.notification.request.content.userInfo
        guard let id = info["id"] as? String, let digest = info["digest"] as? String else { return }
        await Requests.shared.openNotification(id: id, digest: digest, deny: response.actionIdentifier == "DENY")
    }
}

#if os(iOS)
final class AppDelegate: NSObject, UIApplicationDelegate {
    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken token: Data) {
        Task { await Requests.shared.publishToken(token) }
    }
    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        Requests.shared.pushStatus = "Push registration: " + error.localizedDescription
    }
    func application(_ application: UIApplication, didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]? = nil) -> Bool {
        Connection.shared.start()
        Notifications.shared.start()
        return true
    }
}
#else
final class AppDelegate: NSObject, WKApplicationDelegate {
    func applicationDidFinishLaunching() { Connection.shared.start(); Notifications.shared.start() }
}
#endif

@main
struct PilotApp: App {
    #if os(iOS)
    @UIApplicationDelegateAdaptor(AppDelegate.self) var delegate
    #else
    @WKApplicationDelegateAdaptor(AppDelegate.self) var delegate
    #endif
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var model = Requests.shared
    var body: some Scene {
        WindowGroup {
            NavigationStack {
                List {
                    if !model.status.isEmpty { Text(model.status).font(.footnote) }
                    if model.paired {
                        #if os(iOS)
                        if !model.pushStatus.isEmpty { Text(model.pushStatus).font(.footnote) }
                        #endif
                        if model.items.isEmpty { Text("No pending requests") }
                        ForEach(model.items) { item in
                            Button(item.title) { model.selected = item }
                        }
                        Button("Refresh") { Task { await model.perform { try await model.refresh() } } }
                        Button("Stage wrist test") { Task { await model.perform { try await model.stage() } } }
                        Section("Device key fingerprints") {
                            ForEach(["read", "approve"], id: \.self) { purpose in
                                VStack(alignment: .leading) {
                                    Text(purpose == "read" ? "Read" : "Approve")
                                    Text(model.keyFingerprints[purpose] ?? "Unavailable")
                                        .font(.system(.footnote, design: .monospaced))
                                }
                            }
                        }
                    } else {
                        Button("Enroll this device") { Task { await model.perform { try await model.enroll() } } }
                    }
                }.disabled(model.busy)
                .navigationTitle("Agent Hub Pilot")
                .task(id: scenePhase) {
                    guard scenePhase == .active else { return }
                    if model.paired {
                        model.loadKeyFingerprints()
                        await model.refreshAutomatically()
                    }
                    #if os(iOS)
                    if model.paired { await model.registerForPush() }
                    else { await model.perform { await model.checkConnection() } }
                    #endif
                }
                .sheet(item: $model.selected) { item in
                    ScrollView {
                        VStack(alignment: .leading, spacing: 12) {
                            Text(item.title).font(.headline)
                            Text((try? item.verifiedText()) ?? "Invalid request").font(.system(.body, design: .monospaced))
                            if !model.status.isEmpty { Text(model.status).font(.footnote) }
                            Button("Approve") { Task { await model.perform { try await model.decide("approve", item) } } }
                            Button("Deny", role: .destructive) { Task { await model.perform { try await model.decide("deny", item) } } }
                        }.padding().disabled(model.busy)
                    }
                }
            }
        }
    }
}
