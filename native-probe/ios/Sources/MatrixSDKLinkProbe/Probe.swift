import Foundation
import MatrixRustSDK

public enum MatrixSDKLinkProbe {
  // A real native constructor/free round trip. No client build, URL or account.
  public static func performNoNetworkFFIProbe() -> Bool {
    autoreleasepool {
      let builder = ClientBuilder()
      withExtendedLifetime(builder) {}
    }
    return true
  }

  // Compile-only API witnesses. They are never invoked by the no-network test.
  public static func explicitPublicReceiptScopes(room: Room, userId: String) async throws -> [UserReceipt?] {
    let unthreaded = try await room.loadUserReceipt(receiptType: .read, thread: .unthreaded, userId: userId)
    let main = try await room.loadUserReceipt(receiptType: .read, thread: .main, userId: userId)
    return [unthreaded, main]
  }

  public static func mediaSignature(client: Client, source: MediaSource) async throws -> Data {
    try await client.getMediaContent(mediaSource: source, progressWatcher: nil)
  }
}
