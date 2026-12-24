import UIKit
import WebKit

@main
class AppDelegate: UIResponder, UIApplicationDelegate {
    func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        let web = UIWebView()
        web.loadRequest(URLRequest(url: URL(string: "http://insecure.example.com/login")!))
        let pasteboard = UIPasteboard.general
        pasteboard.string = "demo-token"
        NSLog("debug token %@", "demo")
        return true
    }
}
