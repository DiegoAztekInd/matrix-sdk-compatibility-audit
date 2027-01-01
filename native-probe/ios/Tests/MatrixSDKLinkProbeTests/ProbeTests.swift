import XCTest
@testable import MatrixSDKLinkProbe

final class ProbeTests: XCTestCase {
  func testOfficialSDKNativeConstructorReturns() {
    XCTAssertTrue(MatrixSDKLinkProbe.performNoNetworkFFIProbe())
  }
}
