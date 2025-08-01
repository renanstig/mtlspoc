//
//  ViewController.swift
//  mtlsPOC
//
//  Created by Renan Camaforte on 24.07.25.
//

import UIKit

typealias UserCertificate = (data: Data, password: String)

class ViewController: UIViewController {

    override func viewDidLoad() {
        super.viewDidLoad()
    }
    
    @IBAction func retry(sender: UIButton) {
        performMTLSRequest()
    }

    func performMTLSRequest() {
        
        let (identity, certs) = loadIdentity(fromP12: "client_full", password: "1234")
        guard let identity = identity, let certs = certs else {
            print("❌ Cannot proceed without identity")
            return
        }
        
        for (index, cert) in certs.enumerated() {
            if let summary = SecCertificateCopySubjectSummary(cert) as String? {
                print("📜 Certificate [\(index)]: \(summary)")
            } else {
                print("📜 Certificate [\(index)]: (No summary)")
            }
        }
        
        var privateKey: SecKey?
        let status = SecIdentityCopyPrivateKey(identity, &privateKey)

        if status == errSecSuccess, privateKey != nil {
            print("🔐 Private key is present in identity")
        } else {
            print("❌ Private key missing in identity")
        }

        let delegate = MTLSDelegate(identity: identity, certificates: certs)
        let session = URLSession(configuration: .default, delegate: delegate, delegateQueue: nil)

        guard let url = URL(string: "https://ss3.at.docu-tools.com") else { return }

        let task = session.dataTask(with: url) { data, response, error in
            if let error = error {
                print("❌ Request failed: \(error.localizedDescription)")
                return
            }
            if let response = response as? HTTPURLResponse {
                print("✅ Response status code: \(response.statusCode)")
            }
            if let data = data, let body = String(data: data, encoding: .utf8) {
                print("📦 Response body: \n\(body)")
            }
        }

        task.resume()
    }

    func loadIdentity(fromP12 p12Name: String, password: String) -> (identity: SecIdentity?, certs: [SecCertificate]?) {
        guard let p12URL = Bundle.main.url(forResource: p12Name, withExtension: "p12"),
              let p12Data = try? Data(contentsOf: p12URL) else {
            print("❌ Could not load .p12 file")
            return (nil, nil)
        }

        let options = [kSecImportExportPassphrase as String: password]
        var items: CFArray?

        let status = SecPKCS12Import(p12Data as CFData, options as CFDictionary, &items)
        guard status == errSecSuccess, let itemArray = items as? [[String: Any]] else {
            print("❌ Failed to extract identity from .p12")
            return (nil, nil)
        }

        let identity = itemArray.first?[kSecImportItemIdentity as String] as! SecIdentity
        let certs = itemArray.first?[kSecImportItemCertChain as String] as? [SecCertificate]
        return (identity, certs)
    }
}

class MTLSDelegate: NSObject, URLSessionDelegate {
    let identity: SecIdentity
    let certificates: [SecCertificate]

    init(identity: SecIdentity, certificates: [SecCertificate]) {
        self.identity = identity
        self.certificates = certificates
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {

        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
           let serverTrust = challenge.protectionSpace.serverTrust,
           let caURL = Bundle.main.url(forResource: "ca", withExtension: "cer"),
           let caData = try? Data(contentsOf: caURL),
           let caCert = SecCertificateCreateWithData(nil, caData as CFData) {

            print("🔐 Using custom root CA for server trust")
            SecTrustSetAnchorCertificates(serverTrust, [caCert] as CFArray)
            SecTrustSetAnchorCertificatesOnly(serverTrust, true)
            var error: CFError?
            if SecTrustEvaluateWithError(serverTrust, &error) {
                print("✅ Server trust succeeded")
                completionHandler(.useCredential, URLCredential(trust: serverTrust))
            } else {
                print("❌ Server trust failed:", error?.localizedDescription ?? "unknown error")
                completionHandler(.cancelAuthenticationChallenge, nil)
            }

            return
        }

        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodClientCertificate {
            print("🔐 Client cert challenge triggered")
            print("✅ Sending client identity")
            let credential = URLCredential(identity: identity, certificates: nil, persistence: .forSession)
            completionHandler(.performDefaultHandling, credential)
            return
        }

        completionHandler(.performDefaultHandling, nil)
    }

    
    func loadPEMCertificate(named name: String) -> SecCertificate? {
        guard let url = Bundle.main.url(forResource: name, withExtension: "cer"),
              let data = try? Data(contentsOf: url) else {
            print("❌ Could not load PEM file")
            return nil
        }

        return SecCertificateCreateWithData(nil, data as CFData)
    }

}

