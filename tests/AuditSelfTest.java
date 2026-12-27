package com.rebirthroot.audit;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

public class AuditSelfTest {
    static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
    public static void main(String[] args) throws Exception {
        String expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        byte[] fixture = "abc".getBytes(StandardCharsets.UTF_8);
        require(expected.equals(AuditUtils.sha256(fixture)), "SHA256 byte fixture");
        require(expected.equals(AuditUtils.sha256(new ByteArrayInputStream(fixture), 3)), "stream digest");
        try {
            AuditUtils.sha256(new ByteArrayInputStream(fixture), 2);
            throw new AssertionError("byte limit not enforced");
        } catch (IOException expectedLimit) {}
        require(AuditUtils.auditEntry("lib/arm64-v8a/libsample.so"), "native file identification");
        require(AuditUtils.auditEntry("assets/fixture.ko"), "module file identification");
        require(!AuditUtils.auditEntry("assets/../private.ko"), "unsafe archive path");
        require(!AuditUtils.auditEntry("classes.dex"), "non-native file excluded");
        require(!AuditUtils.auditEntry("/lib/arm64-v8a/libsample.so"), "absolute archive path");
        Map<String, Object> granted = RootProbe.parse("uid=0\nselinux=Enforcing\nkernel_taint=0\nverified_boot=green\nbootloader_locked=1\nmodule_list=available\nmodule=sample\nmodule=bad pointer\nsecret=discarded\n", 0);
        require(granted.get("status").equals("granted_reported"), "root status");
        require(granted.get("modules").equals(List.of("sample")), "sanitized module list");
        require(!granted.containsKey("secret"), "unexpected output discarded");
        require(granted.get("bootloader_locked").equals(true), "bootloader value type");
        require(RootProbe.parse("uid=2000\nselinux=Enforcing", 0).size() == 1, "non-root response fails closed");
        require(RootProbe.parse("uid=0\nselinux=Enforcing", 1).size() == 1, "nonzero exit fails closed");
        require(!RootProbe.parse("uid=0\nselinux=bad\nkernel_taint=0xdeadbeef", 0).containsKey("kernel_taint"), "unexpected taint format discarded");
        System.out.println("PASS: 15 inert assertions; root was not requested or executed.");
    }
}
