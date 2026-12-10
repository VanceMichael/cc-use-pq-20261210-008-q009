"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __exportStar = (this && this.__exportStar) || function(m, exports) {
    for (var p in m) if (p !== "default" && !Object.prototype.hasOwnProperty.call(exports, p)) __createBinding(exports, m, p);
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.recoverAndReconcile = exports.recoverCrashArchiveTail = exports.diagnoseArchiveCrashTail = void 0;
/**
 * 掉电崩溃归档恢复能力统一门面。
 *
 * - `sealCommitment`：带前驱范围承诺的 CHECKPOINT_SEAL 构造与三态核验；
 * - `crashDiagnosis`：崩溃尾部诊断（最后有效封口点 / 中段历史坏块 / Torn Tail / 脏扇区幽灵）；
 * - `recoveryContinue`：字节保留的安全续写、恢复见证、重发幂等裁决与台账对账。
 *
 * 百切点确定性回归见 `src/adversarial/crashCutCampaign.ts` 的 `runCrashCutCampaign`，
 * 终端入口为 `node dist/cli/main.js crash-campaign`。
 */
__exportStar(require("./sealCommitment"), exports);
__exportStar(require("./crashDiagnosis"), exports);
__exportStar(require("./recoveryContinue"), exports);
var crashDiagnosis_1 = require("./crashDiagnosis");
Object.defineProperty(exports, "diagnoseArchiveCrashTail", { enumerable: true, get: function () { return crashDiagnosis_1.diagnoseCrashTail; } });
var recoveryContinue_1 = require("./recoveryContinue");
Object.defineProperty(exports, "recoverCrashArchiveTail", { enumerable: true, get: function () { return recoveryContinue_1.recoverCrashArchive; } });
var recoveryContinue_2 = require("./recoveryContinue");
Object.defineProperty(exports, "recoverAndReconcile", { enumerable: true, get: function () { return recoveryContinue_2.recoverAndReconcileCrashArchive; } });
