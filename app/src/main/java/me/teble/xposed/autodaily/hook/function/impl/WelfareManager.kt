package me.teble.xposed.autodaily.hook.function.impl

import cn.hutool.core.lang.reflect.MethodHandleUtil
import com.github.kyuubiran.ezxhelper.utils.isPublic
import com.github.kyuubiran.ezxhelper.utils.paramCount
import com.tencent.qphone.base.remote.ToServiceMsg
import me.teble.xposed.autodaily.hook.base.load
import me.teble.xposed.autodaily.hook.function.base.BaseFunction
import me.teble.xposed.autodaily.hook.inject.ServletPool.welfareServlet
import me.teble.xposed.autodaily.hook.inject.servlets.WelfareServlet
import me.teble.xposed.autodaily.hook.utils.OidbUtil
import me.teble.xposed.autodaily.hook.utils.QApplicationUtil.appInterface
import me.teble.xposed.autodaily.task.exception.TaskTimeoutException
import me.teble.xposed.autodaily.utils.LogUtil
import me.teble.xposed.autodaily.utils.getFields
import me.teble.xposed.autodaily.utils.getMethods
import tencent.im.oidb.oidb_sso.OIDBSSOPkg
import java.io.ByteArrayOutputStream
import java.lang.reflect.Method

/**
 * 福利中心签到（QQ会员 → 生活福利 → 福利签到）。
 *
 * 该签到不是普通 HTTP 接口，而是 QQ 的 OIDB 私有协议：命令 0x9e9a(=40602)、serviceType 0，
 * 请求体为 protobuf {1:3, 2:0}。等价于抓包解出的：
 * 0x9e9a_0 -> {1:40602, 2:0, 3:0, 4:{1:3,2:0}, 6:"android x.x.x"}
 * 其中 field4 即 bytes_bodybuffer，field6 为客户端版本（由 OidbUtil 自动填充宿主版本）。
 *
 * 发送方式与群签到(0xeb7)一致：通过 MobileQQServiceBase 把 ToServiceMsg 交给自注入的
 * WelfareServlet，再从 servlet 的响应队列中同步取回 FromServiceMsg，解析 OIDBSSOPkg.uint32_result。
 */
open class WelfareManager : BaseFunction(
    TAG = "WelfareManager"
) {

    lateinit var mRealHandlerReq: Method
    lateinit var mqqService: Any

    override fun init() {
        val cBaseService = load("com.tencent.mobileqq.service.MobileQQServiceBase")!!
        cBaseService.getMethods(false).forEach {
            if (it.returnType == Void.TYPE && it.isPublic) {
                val paramTypes = it.parameterTypes
                if (paramTypes.size >= 2
                    && paramTypes.first() == ToServiceMsg::class.java
                    && paramTypes.last() == Class::class.java) {
                    mRealHandlerReq = it
                    LogUtil.d(it.toString())
                }
            }
        }
        appInterface.getFields(false).forEach {
            if (cBaseService.isAssignableFrom(it.type)) {
                LogUtil.d(it.name)
                it.isAccessible = true
                mqqService = it.get(appInterface)!!
            }
        }
        if (!this::mqqService.isInitialized) { // 9.2.70 修复
            appInterface.getMethods(false).forEach {
                if (it.returnType == cBaseService && it.isPublic
                    && it.name == "getMobileQQService" && it.paramCount == 0) {
                    LogUtil.d(it.toString())
                    it.isAccessible = true
                    mqqService = it.invoke(appInterface)!!
                }
            }
        }
        if (!this::mRealHandlerReq.isInitialized) {
            throw RuntimeException("初始化失败 -> mRealHandlerReq")
        }
        if (!this::mqqService.isInitialized) {
            throw RuntimeException("初始化失败 -> mqqService")
        }
    }

    private fun sendReq(toServiceMsg: ToServiceMsg) {
        // qq <= 8.9.8
        toServiceMsg.extraData.putBoolean("req_pb_protocol_flag", true)
        // qq >= 8.9.10
        toServiceMsg.attributes["req_pb_protocol_flag"] = true
        if (mRealHandlerReq.parameterTypes.size == 2) {
            MethodHandleUtil.invokeSpecial<Unit>(mqqService, mRealHandlerReq, toServiceMsg, WelfareServlet::class.java)
        } else {
            MethodHandleUtil.invokeSpecial<Unit>(mqqService, mRealHandlerReq, toServiceMsg, null, WelfareServlet::class.java)
        }
    }

    private fun signIn(prefix: String, cmdFlag: Int, serviceType: Int, bodyHex: String, f1: Int, f2: Int): Int {
        val cmdString = "${prefix}.0x${Integer.toHexString(cmdFlag)}_$serviceType"
        val body = if (bodyHex.isNotBlank() && bodyHex != "-") parseHex(bodyHex) else encodeBody(f1, f2)
        LogUtil.i("welfare signIn -> cmd: $cmdString, body: ${hex(body, body.size)}")
        val toServiceMsg = OidbUtil.makeOIDBPkg(cmdString, cmdFlag, serviceType, body)
        // trpc 通道由客户端自己带 4 字节长度头，普通 OidbSvc 由 MSF 补
        if (prefix.startsWith("OidbSvcTrpcTcp", true)) {
            val raw = toServiceMsg.wupBuffer
            val framed = ByteArray(raw.size + 4)
            val n = raw.size
            framed[0] = (n ushr 24).toByte()
            framed[1] = (n ushr 16).toByte()
            framed[2] = (n ushr 8).toByte()
            framed[3] = n.toByte()
            System.arraycopy(raw, 0, framed, 4, n)
            toServiceMsg.putWupBuffer(framed)
            LogUtil.i("welfare signIn -> framed: ${hex(framed, framed.size)}")
        }
        toServiceMsg.appSeq = welfareServlet.generateSeq()
        toServiceMsg.timeout = 10_000L
        sendReq(toServiceMsg)
        return toServiceMsg.appSeq
    }

    /**
     * 发送签到包并同步等待响应。
     * @param bodyHex 原始请求体 hex（如 08011000）；为空或 "-" 时按 f1/f2 生成
     * @return 空串表示签到成功；非空为失败原因（含服务端 result / errorMsg）
     */
    open fun syncSignIn(
        prefix: String = "OidbSvcTrpcTcp",
        cmdHex: String = "9e9a",
        serviceType: Int = 0,
        bodyHex: String = "",
        f1: Int = 1,
        f2: Int = 0
    ): String {
        val cmdFlag = parseCmd(cmdHex)
        val seq = signIn(prefix, cmdFlag, serviceType, bodyHex, f1, f2)
        val startTime = System.currentTimeMillis()
        while (System.currentTimeMillis() - startTime < 15_000) {
            Thread.sleep(120)
            val fromServiceMsg = welfareServlet.getReceiveAndRemove(seq) ?: continue
            LogUtil.i("welfare resp failCode=${fromServiceMsg.resultCode} cmd=${fromServiceMsg.serviceCmd}")
            return parseResult(fromServiceMsg.wupBuffer, cmdFlag)
        }
        LogUtil.i("福利中心签到超时")
        throw TaskTimeoutException("福利中心签到超时")
    }

    /**
     * 解析响应。QQ 的 wupBuffer 可能带 1~4 字节长度/版本前缀，
     * 因此按偏移逐个尝试解析，并以 uint32_command 是否等于期望命令作为校验。
     */
    private fun parseResult(buf: ByteArray?, expectedCmd: Int): String {
        if (buf == null || buf.isEmpty()) {
            LogUtil.w("福利中心签到响应为空")
            return "响应为空"
        }
        LogUtil.i("welfare resp len=${buf.size} head=${hex(buf, 64)}")
        val pkg = findOidbPkg(buf, expectedCmd)
        if (pkg == null) {
            LogUtil.w("福利中心签到响应无法按 OIDBSSOPkg 解析")
            return "响应解析失败(len=${buf.size},head=${hex(buf, 16)})"
        }
        val result = pkg.uint32_result.get()
        val errMsg = runCatching { pkg.str_error_msg.get() }.getOrDefault("")
        LogUtil.i(
            "福利中心签到响应 -> command=${pkg.uint32_command.get()} " +
                "serviceType=${pkg.uint32_service_type.get()} result=$result msg=$errMsg " +
                "body=${hex(pkg.bytes_bodybuffer.get().toByteArray(), 64)}"
        )
        return if (result == 0) "" else "result=$result${if (errMsg.isNotEmpty()) " msg=$errMsg" else ""}"
    }

    private fun findOidbPkg(buf: ByteArray, expectedCmd: Int): OIDBSSOPkg? {
        val maxOffset = minOf(buf.size - 1, 32)
        // 优先：command 匹配
        for (off in 0..maxOffset) {
            val p = tryParseOidb(buf, off) ?: continue
            if (p.uint32_command.get() == expectedCmd) return p
        }
        // 次选：command 未回传但带 result 字段
        for (off in 0..maxOffset) {
            val p = tryParseOidb(buf, off) ?: continue
            if (p.uint32_result.has()) return p
        }
        return null
    }

    private fun tryParseOidb(buf: ByteArray, offset: Int): OIDBSSOPkg? = runCatching {
        val pkg = OIDBSSOPkg()
        pkg.mergeFrom(buf.copyOfRange(offset, buf.size))
        pkg
    }.getOrNull()

    private fun hex(buf: ByteArray, max: Int): String =
        buf.copyOfRange(0, minOf(buf.size, max)).joinToString("") { "%02x".format(it) }

    private fun parseHex(str: String): ByteArray {
        val h = str.trim().removePrefix("0x").replace(" ", "").replace("\n", "")
        require(h.length % 2 == 0 && h.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) {
            "body hex 不合法: $str"
        }
        return ByteArray(h.length / 2) { h.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }

    /** 解析 "9e9a" / "0x9e9a" 形式的命令号 */
    private fun parseCmd(cmdHex: String): Int {
        val hex = cmdHex.trim().removePrefix("0x").removePrefix("0X")
        return hex.toInt(16)
    }

    /** 编码请求体 protobuf：field1(varint), field2(varint) */
    private fun encodeBody(f1: Int, f2: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(encodeVarint(((1 shl 3) or 0).toLong()))
        out.write(encodeVarint(f1.toLong()))
        out.write(encodeVarint(((2 shl 3) or 0).toLong()))
        out.write(encodeVarint(f2.toLong()))
        return out.toByteArray()
    }

    private fun encodeVarint(value: Long): ByteArray {
        var v = value
        val out = ByteArrayOutputStream()
        while (v and 0x7FL.inv() != 0L) {
            out.write(((v and 0x7F) or 0x80).toInt())
            v = v ushr 7
        }
        out.write(v.toInt())
        return out.toByteArray()
    }
}
