# 保留 WebView JavascriptInterface 桥接方法
-keepclassmembers class com.xiongruichen.apikeyvault.VaultBridge {
    @android.webkit.JavascriptInterface <methods>;
}

# 保留 BouncyCastle scrypt 相关类
-keep class org.bouncycastle.crypto.generators.SCrypt { *; }
-dontwarn org.bouncycastle.**
