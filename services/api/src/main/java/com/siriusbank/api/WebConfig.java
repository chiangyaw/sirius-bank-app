package com.siriusbank.api;

import org.springframework.context.annotation.ComponentScan;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

/**
 * Spring MVC servlet-level config. Component-scans the controllers.
 * @EnableWebMvc + request-param data binding to POJOs is precisely the surface
 * that CVE-2022-22965 (Spring4Shell) abuses.
 */
@Configuration
@EnableWebMvc
@ComponentScan(basePackages = "com.siriusbank.api.web")
public class WebConfig {
}
