// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// @possessio/react-native. Configure the native side first (AppDelegate / MainApplication):
// the allowed origins live there, never here (BK-B3).
import { NativeModules, TurboModuleRegistry } from "react-native";
import { createPossessio, type NativePossessio } from "./core";

const native = (NativeModules.Possessio ?? TurboModuleRegistry.get("Possessio") ?? null) as NativePossessio | null;

/** The binding. With the native module missing, every call fails with `nativeModuleMissing` (BK-B4). */
export const Possessio = createPossessio(native);

export * from "./core";
