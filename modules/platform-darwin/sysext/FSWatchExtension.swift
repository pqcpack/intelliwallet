import Foundation
import os.log

@main
struct FSWatchExtensionMain {
    static let logger = Logger(subsystem: "com.fswatchagent.es-extension", category: "lifecycle")

    static func main() {
        let socketPath = ProcessInfo.processInfo.environment["FSWATCH_ES_SOCKET"] ?? "/var/run/fswatch-agent/es.sock"
        let expectedTeam = ProcessInfo.processInfo.environment["FSWATCH_EXPECTED_TEAM_ID"] ?? ""

        logger.info("Starting fswatch-agent Endpoint Security System Extension on \(socketPath, privacy: .public)")
        let rc = fswatch_es_start(socketPath, expectedTeam)
        if rc != 0 {
            logger.error("Failed to initialize Endpoint Security client rc=\(rc). Check com.apple.developer.endpoint-security.client entitlement & Full Disk Access.")
            exit(EXIT_FAILURE)
        }

        signal(SIGTERM) { _ in
            fswatch_es_stop()
            exit(EXIT_SUCCESS)
        }
        dispatchMain()
    }
}
