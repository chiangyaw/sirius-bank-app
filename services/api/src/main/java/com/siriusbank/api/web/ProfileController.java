package com.siriusbank.api.web;

import com.siriusbank.api.model.CustomerForm;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Map;

/**
 * "Update your profile" endpoint.
 *
 * ⚠️ THIS IS THE SPRING4SHELL SURFACE (CVE-2022-22965). The method binds arbitrary
 * request parameters onto a POJO (CustomerForm). On a vulnerable Spring version
 * running as a WAR on standalone Tomcat + JDK 9+, an attacker can send crafted
 * `class.module.classLoader.*` parameters that Spring binds through the getter chain,
 * reconfiguring Tomcat's AccessLogValve to write an attacker-controlled JSP file
 * (a webshell) into the web root — yielding remote code execution.
 *
 * The functional behaviour (echoing the profile) is irrelevant; the data-binding is
 * the whole point.
 */
@RestController
public class ProfileController {

    @PostMapping("/api/profile")
    public Map<String, Object> updateProfile(CustomerForm form) {
        Map<String, Object> resp = new HashMap<>();
        resp.put("ok", true);
        resp.put("username", form.getUsername());
        resp.put("fullName", form.getFullName());
        resp.put("email", form.getEmail());
        resp.put("address", form.getAddress());
        resp.put("message", "Profile updated");
        return resp;
    }
}
