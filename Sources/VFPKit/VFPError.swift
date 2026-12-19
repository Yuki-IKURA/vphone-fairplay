import Foundation

public enum VFPVersion {
    public static let short = "0.1.0"
}

public enum VFPError: Error, LocalizedError, CustomStringConvertible {
    case message(String)
    case usage(String)
    case bridge(String)
    case unsupported(String)

    public var errorDescription: String? {
        switch self {
        case .message(let text), .usage(let text), .bridge(let text), .unsupported(let text):
            return text
        }
    }

    public var description: String {
        errorDescription ?? "unknown error"
    }
}

public func vfpError(_ message: String) -> VFPError {
    .message(message)
}
