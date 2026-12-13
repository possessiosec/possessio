// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
package dev.possessio.flutter

import android.app.Activity
import android.os.Handler
import android.os.Looper
import dev.possessio.bridge.BridgeMessages
import dev.possessio.bridge.PossessioBridge
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.Executors

/**
 * Plugin do Flutter no Android: converte tipos e chama o [PossessioBridge] fora da main thread.
 * A chave e o proof ficam no Kotlin (BK-B1).
 *
 * Em `MainActivity.configureFlutterEngine` (ou `Application.onCreate`), antes do Dart chamar
 * (as origens ficam aqui, BK-B3):
 * ```
 * PossessioPlugin.bridge = PossessioAndroid.bridge(applicationContext, listOf("https://api.example.com"), "com.example.app") {
 *     PossessioPlugin.activity
 * }
 * ```
 */
public class PossessioPlugin : FlutterPlugin, MethodChannel.MethodCallHandler, ActivityAware {
    public companion object {
        @Volatile @JvmStatic public var bridge: PossessioBridge? = null
        /** A Activity atual, para o Credential Manager (passkey). */
        @Volatile @JvmStatic public var activity: Activity? = null
        private val executor = Executors.newCachedThreadPool()
    }

    private var channel: MethodChannel? = null
    private val main = Handler(Looper.getMainLooper())

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel = MethodChannel(binding.binaryMessenger, "dev.possessio/bridge").also { it.setMethodCallHandler(this) }
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel?.setMethodCallHandler(null)
        channel = null
    }

    override fun onAttachedToActivity(binding: ActivityPluginBinding) { activity = binding.activity }
    override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) { activity = binding.activity }
    override fun onDetachedFromActivityForConfigChanges() { activity = null }
    override fun onDetachedFromActivity() { activity = null }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        val b = bridge ?: return result.error("notConfigured", "notConfigured", null)
        executor.execute {
            try {
                val value: Any? = when (call.method) {
                    "startSession" -> BridgeMessages.session(b.startSession())
                    "endSession" -> { b.endSession(); null }
                    "session" -> b.session()?.let(BridgeMessages::session)
                    "fetch" -> BridgeMessages.response(b.fetch(BridgeMessages.request(args(call))))
                    "createMtlsKey" -> BridgeMessages.mtlsKey(b.createMtlsKey(call.argument<String>("generation")!!, call.argument<String>("challenge")))
                    "installCertificate" -> BridgeMessages.certificate(
                        b.installCertificate(call.argument<String>("generation")!!, BridgeMessages.chain(call.argument<List<Any?>>("chain")!!)),
                    )
                    "deleteMtls" -> { b.deleteMtls(call.argument<String>("generation")!!); null }
                    "attest" -> BridgeMessages.attestation(b.attest(call.argument<String>("challenge")!!))
                    "passkeyRegister" -> b.passkeyRegister(call.argument<String>("optionsJson")!!)
                    "passkeyAuthenticate" -> b.passkeyAuthenticate(call.argument<String>("optionsJson")!!)
                    "resetConnections" -> { b.resetConnections(); null }
                    else -> { main.post { result.notImplemented() }; return@execute }
                }
                main.post { result.success(value) }
            } catch (e: Throwable) {
                // Só código e host chegam ao Dart; nunca a mensagem de origem (BK-B10).
                val err = BridgeMessages.error(e)
                val code = err["code"] as String
                main.post { result.error(code, code, mapOf("host" to err["host"])) }
            }
        }
    }

    @Suppress("UNCHECKED_CAST")
    private fun args(call: MethodCall): Map<String, Any?> = (call.arguments as? Map<String, Any?>) ?: emptyMap()
}
