import XCTest

final class WorkflowFixtureTests: XCTestCase {
    func testAppLaunches() {
        let app = XCUIApplication()
        app.launch()
        XCTAssertTrue(app.staticTexts["Workflow fixture"].exists)
    }
}
