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

    private fun signIn(prefix: String, cmdHex: String, serviceType: Int, f1: Int, f2: Int): Int {
        val cmdFlag = parseCmd(cmdHex)
        val cmdString = "${prefix}.0x${Integer.toHexString(cmdFlag)}_$serviceType"
        val body = encodeBody(f1, f2)
        LogUtil.i("welfare signIn -> cmd: $cmdString, body: ${body.joinToString("") { "%02x".format(it) }}")
        val toServiceMsg = OidbUtil.makeOIDBPkg(cmdString, cmdFlag, serviceType, body).apply {
            appSeq = welfareServlet.generateSeq()
            timeout = 10_000L
        }
        sendReq(toServiceMsg)
        return toServiceMsg.appSeq
    }

    open fun syncSignIn(
        prefix: String = "OidbSvc",
        cmdHex: String = "9e9a",
        serviceType: Int = 0,
        f1: Int = 3,
        f2: Int = 0
    ): Boolean {
        val seq = signIn(prefix, cmdHex, serviceType, f1, f2)
        val startTime = System.currentTimeMillis()
        while (System.currentTimeMillis() - startTime < 15_000) {
            Thread.sleep(120)
            val fromServiceMsg = welfareServlet.getReceiveAndRemove(seq) ?: continue
            return parseResult(fromServiceMsg.wupBuffer)
        }
        LogUtil.i("福利中心签到超时")
        throw TaskTimeoutException("福利中心签到超时")
    }

    private fun parseResult(buf: ByteArray?): Boolean {
        if (buf == null || buf.isEmpty()) return false
        return runCatching {
            val pkg = OIDBSSOPkg().mergeFrom(buf) as OIDBSSOPkg
            val result = pkg.uint32_result.get()
            LogUtil.i("福利中心签到响应 -> result: $result, msg: ${pkg.str_error_msg.get()}")
            result == 0
        }.getOrElse {
            LogUtil.e(it, "解析福利中心签到响应失败")
            false
        }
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
