package com.example.kindeoidcdemo.controller;

import com.example.kindeoidcdemo.service.KindeService;
import com.kinde.token.KindeTokens;
import com.kinde.user.UserInfo;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.util.List;

@Controller
public class HomeController {

    private final KindeService kindeService;

    public HomeController(KindeService kindeService) {
        this.kindeService = kindeService;
    }

    @GetMapping("/")
    public String index() {
        return "index";
    }

    @GetMapping("/login")
    public String login(HttpServletRequest request) {
        return "redirect:" + kindeService.getLoginUrl();
    }

    @GetMapping("/kinde-j2ee-app/login")
    public String callback(@RequestParam("code") String code, HttpServletRequest request, Model model) {
        UserInfo userInfo = kindeService.handleCallback(code, request);
        KindeTokens tokens = kindeService.getTokens(code, request);
        List<String> permissions = kindeService.getPermissions(tokens);
        Object featureFlag = kindeService.getFeatureFlag(tokens, "example_feature");
        List<String> roles = kindeService.getRoles(tokens);

        model.addAttribute("user", userInfo);
        model.addAttribute("permissions", permissions);
        model.addAttribute("featureFlag", featureFlag != null ? featureFlag.toString() : "Not found");
        model.addAttribute("roles", roles);
        return "home";
    }

    @GetMapping("/home")
    public String home(@AuthenticationPrincipal OidcUser principal, Model model) {
        model.addAttribute("user", principal.getClaims());
        return "home";
    }

    @GetMapping("/logout")
    public String logout() throws Exception {
        return "redirect:" + kindeService.getLogoutUrl();
    }
}