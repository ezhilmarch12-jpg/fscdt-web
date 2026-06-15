package com.apollo.fscdt.web;

import com.apollo.fscdt.service.SystemContext;

import javax.servlet.ServletContextEvent;
import javax.servlet.ServletContextListener;
import javax.servlet.annotation.WebListener;

/** Initialises the FSCDT system (DB, Key Authority, ABE keys) at app startup. */
@WebListener
public class StartupListener implements ServletContextListener {

    @Override
    public void contextInitialized(ServletContextEvent sce) {
        try {
            SystemContext.get();
            sce.getServletContext().log("FSCDT system initialised");
        } catch (Exception e) {
            sce.getServletContext().log("FSCDT init failed: " + e.getMessage(), e);
        }
    }

    @Override
    public void contextDestroyed(ServletContextEvent sce) {
        // no-op
    }
}
