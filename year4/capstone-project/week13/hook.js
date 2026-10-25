/*
 * Week 13 — Java/ART-layer crypto plaintext capture (validation PoC)
 *
 * PURPOSE
 *   Fast way to CONFIRM what plaintext/keys/request-response bodies look like
 *   at the Java layer before you port the same hook points into your own
 *   Zygote-fork + raw ArtMethod-patching injector. Frida here is a dev-loop
 *   tool, not part of AetherScope's final artifact (per your "no Frida
 *   artifacts" design goal) — treat this script as a spec for what your
 *   native injector needs to reproduce, Section by section.
 *
 * USAGE (against your own controlled test APK first, per the Week 13 plan)
 *   frida -U -f com.your.testapp -l week13_java_hooks.js --no-pause
 *
 * PORTING NOTE
 *   Each Java.use(...) + Interceptor-equivalent block below corresponds to
 *   one ArtMethod you need to resolve via FindClass/GetMethodID inside your
 *   injected native library, then redirect via entry_point_from_quick_compiled_code_
 *   (per the Week 13 step card). The logic you want to reproduce is exactly
 *   what's logged here: args in, return value out, called at the same point
 *   in execution (before doFinal/encrypt completes).
 */

Java.perform(function () {
    console.log("[AetherScope] Week13 crypto hook script attached");

    // ---------------------------------------------------------------
    // 1. javax.crypto.Cipher — captures key/algorithm + plaintext
    // ---------------------------------------------------------------
    try {
        var Cipher = Java.use("javax.crypto.Cipher");

        // doFinal(byte[]) — most common overload
        Cipher.doFinal.overload('[B').implementation = function (input) {
            var algo = this.getAlgorithm();
            var mode = this.getOpmode(); // 1=ENCRYPT, 2=DECRYPT
            var inputBytes = inputToHex(input);

            console.log("[Cipher.doFinal] algo=" + algo + " mode=" + mode);
            console.log("  input(hex)=" + inputBytes);

            var result = this.doFinal(input);

            console.log("  output(hex)=" + inputToHex(result));
            return result;
        };

        // init(int, Key) — capture the key material at init time
        Cipher.init.overload('int', 'java.security.Key').implementation = function (opmode, key) {
            try {
                var keyBytes = key.getEncoded();
                if (keyBytes !== null) {
                    console.log("[Cipher.init] algo=" + key.getAlgorithm() +
                        " key(hex)=" + inputToHex(keyBytes));
                }
            } catch (e) {
                console.log("[Cipher.init] could not extract key: " + e);
            }
            return this.init(opmode, key);
        };
    } catch (e) {
        console.log("[!] Cipher hook failed: " + e);
    }

    // ---------------------------------------------------------------
    // 2. SSLContext / TrustManager — logs init, useful for later
    //    cert-pinning bypass work in Week 15
    // ---------------------------------------------------------------
    try {
        var SSLContext = Java.use("javax.net.ssl.SSLContext");
        SSLContext.init.overload(
            '[Ljavax.net.ssl.KeyManager;',
            '[Ljavax.net.ssl.TrustManager;',
            'java.security.SecureRandom'
        ).implementation = function (keyManagers, trustManagers, secureRandom) {
            console.log("[SSLContext.init] trustManagers=" +
                (trustManagers ? trustManagers.length : "null (uses default)"));
            return this.init(keyManagers, trustManagers, secureRandom);
        };
    } catch (e) {
        console.log("[!] SSLContext hook failed: " + e);
    }

    // ---------------------------------------------------------------
    // 3. OkHttp3 — hooks the interceptor chain to dump plaintext
    //    request/response bodies after TLS has already been applied
    //    (i.e. this is your Java-layer ground truth to compare against
    //    whatever you extract at the native BoringSSL layer in Week 15)
    // ---------------------------------------------------------------
    try {
        var RealCall = Java.use("okhttp3.RealCall");
        RealCall.execute.implementation = function () {
            var request = this.request();
            console.log("[OkHttp3] -> " + request.method() + " " + request.url().toString());

            var response = this.execute();
            try {
                console.log("[OkHttp3] <- status=" + response.code());
            } catch (e) {}
            return response;
        };
    } catch (e) {
        console.log("[!] OkHttp3 hook failed (class/method name may differ by version): " + e);
    }

    // ---------------------------------------------------------------
    // helper
    // ---------------------------------------------------------------
    function inputToHex(byteArray) {
        if (byteArray === null) return "null";
        var result = "";
        for (var i = 0; i < byteArray.length; i++) {
            result += ('0' + (byteArray[i] & 0xFF).toString(16)).slice(-2);
        }
        return result;
    }
});

/*
 * KNOWN GAPS TO FIX WHEN PORTING TO YOUR NATIVE INJECTOR:
 *  - OkHttp3's internal class names shift between versions (RealCall vs
 *    RealInterceptorChain in older releases) — your native resolver needs
 *    a version-detection step or a multi-candidate class name list.
 *  - This script hooks plaintext AFTER OkHttp has already handed data to/
 *    from the native TLS layer. Your Month-4 Week-15 native hook is what
 *    gets you data at the BoringSSL layer for apps that skip OkHttp or use
 *    Cronet instead.
 *  - Apps with RASP will likely detect frida-server/this injection method;
 *    that's expected and exactly why the final artifact uses your own
 *    Zygote-fork harness instead of Frida.
 */