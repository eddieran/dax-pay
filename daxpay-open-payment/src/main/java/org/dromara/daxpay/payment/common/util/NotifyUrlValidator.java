package org.dromara.daxpay.payment.common.util;

import cn.bootx.platform.core.exception.ValidationFailedException;
import cn.hutool.core.util.StrUtil;
import lombok.experimental.UtilityClass;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;

/**
 * 商户回调URL校验工具.
 *
 * <p>该工具校验外部传入的异步通知URL（notifyUrl/returnUrl）是否安全,
 * 拒绝以下情形以避免SSRF:</p>
 * <ul>
 *  <li>非http/https协议</li>
 *  <li>带 userinfo 的URL（http://user@host/...）</li>
 *  <li>解析后命中私有/回环/链路本地/CGNAT/IPv6本地地址</li>
 * </ul>
 *
 * @author dromara security
 * @since 2026
 */
@UtilityClass
public class NotifyUrlValidator {

    /**
     * 校验异步通知URL.
     *
     * @param url 待校验URL
     * @throws ValidationFailedException 校验失败抛异常
     */
    public void validate(String url) {
        if (StrUtil.isBlank(url)) {
            return;
        }
        URI uri;
        try {
            uri = new URI(url);
        } catch (URISyntaxException e) {
            throw new ValidationFailedException("异步通知URL格式不合法");
        }
        String scheme = uri.getScheme();
        if (scheme == null || !(scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))) {
            throw new ValidationFailedException("异步通知URL必须使用http或https协议");
        }
        if (StrUtil.isNotBlank(uri.getUserInfo())) {
            throw new ValidationFailedException("异步通知URL不允许包含用户信息");
        }
        String host = uri.getHost();
        if (StrUtil.isBlank(host)) {
            throw new ValidationFailedException("异步通知URL host不可为空");
        }
        // DNS解析后的所有IP都需要校验, 防止DNS rebinding绕过
        try {
            InetAddress[] addrs = InetAddress.getAllByName(host);
            for (InetAddress addr : addrs) {
                if (isBlocked(addr)) {
                    throw new ValidationFailedException("异步通知URL不允许指向内网地址");
                }
            }
        } catch (UnknownHostException e) {
            throw new ValidationFailedException("异步通知URL host无法解析");
        }
    }

    /**
     * 判断是否为禁止的内网/本地地址.
     */
    private boolean isBlocked(InetAddress addr) {
        if (addr.isLoopbackAddress()
                || addr.isLinkLocalAddress()
                || addr.isAnyLocalAddress()
                || addr.isMulticastAddress()
                || addr.isSiteLocalAddress()) {
            return true;
        }
        if (addr instanceof Inet4Address) {
            byte[] b = addr.getAddress();
            int o0 = b[0] & 0xff;
            int o1 = b[1] & 0xff;
            // CGNAT 100.64.0.0/10
            if (o0 == 100 && (o1 >= 64 && o1 <= 127)) {
                return true;
            }
            // 169.254.0.0/16 (link-local — already covered, defense-in-depth)
            if (o0 == 169 && o1 == 254) {
                return true;
            }
            // 0.0.0.0/8 — already by isAnyLocalAddress
            // 224-255 — already by isMulticastAddress
        }
        if (addr instanceof Inet6Address) {
            // ULA fc00::/7 — site-local already handled, defense-in-depth
            byte first = addr.getAddress()[0];
            if ((first & 0xfe) == 0xfc) {
                return true;
            }
        }
        return false;
    }
}
