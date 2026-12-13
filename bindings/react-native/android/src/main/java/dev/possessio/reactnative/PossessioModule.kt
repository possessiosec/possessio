// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
package dev.possessio.reactnative

import com.facebook.react.ReactPackage
import com.facebook.react.bridge.Arguments
import com.facebook.react.bridge.NativeModule
import com.facebook.react.bridge.Promise
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.bridge.ReactContextBaseJavaModule
import com.facebook.react.bridge.ReactMethod
import com.facebook.react.bridge.ReadableArray
import com.facebook.react.bridge.ReadableMap
import com.facebook.react.uimanager.ViewManager
import dev.possessio.bridge.BridgeMessages
import dev.possessio.bridge.PossessioBridge
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * Módulo nativo do React Native no Android: converte tipos e chama o [PossessioBridge] fora da
 * main thread. A chave e o proof ficam no Kotlin (BK-B1).
 *
 * Em `MainApplication.onCreate`, antes de o JS rodar (as origens ficam aqui, BK-B3):
 * ```
 * PossessioModule.bridge = PossessioAndroid.bridge(this, listOf("https://api.example.com"), "com.example.app") {
 *     (this as ReactApplication).reactHost?.currentReactContext?.currentActivity
 * }
 * ```
 */
public class PossessioModule(context: ReactApplicationContext) : ReactContextBaseJavaModule(context) {
    public companion object {
        @Volatile @JvmStatic public var bridge: PossessioBridge? = null
        private val executor: ExecutorService = Executors.newCachedThreadPool()
    }

    override fun getName(): String = "Possessio"

    @ReactMethod public fun startSession(promise: Promise): Unit = run(promise) { BridgeMessages.session(it.startSession()) }

    @ReactMethod public fun endSession(promise: Promise): Unit = run(promise) { it.endSession(); null }

    @ReactMethod public fun session(promise: Promise): Unit = run(promise) { b -> b.session()?.let(BridgeMessages::session) }

    @ReactMethod public fun fetch(request: ReadableMap, promise: Promise) {
        val m = request.toHashMap()
        run(promise) { BridgeMessages.response(it.fetch(BridgeMessages.request(m))) }
    }

    @ReactMethod public fun createMtlsKey(generation: String, challenge: String?, promise: Promise): Unit =
        run(promise) { BridgeMessages.mtlsKey(it.createMtlsKey(generation, challenge)) }

    @ReactMethod public fun installCertificate(generation: String, chain: ReadableArray, promise: Promise) {
        val list = chain.toArrayList()
        run(promise) { BridgeMessages.certificate(it.installCertificate(generation, BridgeMessages.chain(list))) }
    }

    @ReactMethod public fun deleteMtls(generation: String, promise: Promise): Unit = run(promise) { it.deleteMtls(generation); null }

    @ReactMethod public fun attest(challenge: String, promise: Promise): Unit = run(promise) { BridgeMessages.attestation(it.attest(challenge)) }

    @ReactMethod public fun passkeyRegister(options: String, promise: Promise): Unit = run(promise) { it.passkeyRegister(options) }

    @ReactMethod public fun passkeyAuthenticate(options: String, promise: Promise): Unit = run(promise) { it.passkeyAuthenticate(options) }

    @ReactMethod public fun resetConnections(promise: Promise): Unit = run(promise) { it.resetConnections(); null }

    private fun run(promise: Promise, op: (PossessioBridge) -> Any?) {
        val b = bridge ?: return promise.reject("notConfigured", "notConfigured")
        executor.execute {
            try {
                promise.resolve(toJs(op(b)))
            } catch (e: Throwable) {
                // Só código e host chegam ao JS; nunca a mensagem de origem (BK-B10).
                val err = BridgeMessages.error(e)
                val code = err["code"] as String
                val info = Arguments.createMap().apply { (err["host"] as? String)?.let { putString("host", it) } }
                promise.reject(code, code, info)
            }
        }
    }

    @Suppress("UNCHECKED_CAST")
    private fun toJs(v: Any?): Any? = when (v) {
        is Map<*, *> -> Arguments.makeNativeMap(v as Map<String, Any?>)
        else -> v
    }
}

public class PossessioPackage : ReactPackage {
    override fun createNativeModules(context: ReactApplicationContext): List<NativeModule> = listOf(PossessioModule(context))
    override fun createViewManagers(context: ReactApplicationContext): List<ViewManager<*, *>> = emptyList()
}
