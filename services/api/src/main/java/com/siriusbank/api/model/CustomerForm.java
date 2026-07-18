package com.siriusbank.api.model;

/**
 * Plain POJO used for form/request-param data binding on the /profile endpoint.
 *
 * The mere existence of a controller method that binds request parameters onto a
 * bean like this (getters/setters over a nested object graph) is the precondition
 * for Spring4Shell (CVE-2022-22965): the attacker walks the getter chain
 * class.module.classLoader.* to reconfigure Tomcat's AccessLogValve and write a
 * JSP webshell.
 */
public class CustomerForm {

    private String username;
    private String fullName;
    private String email;
    private String address;

    public String getUsername()          { return username; }
    public void   setUsername(String v)  { this.username = v; }

    public String getFullName()          { return fullName; }
    public void   setFullName(String v)  { this.fullName = v; }

    public String getEmail()             { return email; }
    public void   setEmail(String v)     { this.email = v; }

    public String getAddress()           { return address; }
    public void   setAddress(String v)   { this.address = v; }
}
