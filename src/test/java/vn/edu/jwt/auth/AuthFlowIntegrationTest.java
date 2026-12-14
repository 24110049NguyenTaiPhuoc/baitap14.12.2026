package vn.edu.jwt.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AuthFlowIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    void registrationRefreshRotationAndLogoutRevokeAccess() throws Exception {
        MvcResult registration = mockMvc.perform(post("/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"student1","email":"student1@example.com","password":"password123"}
                                """))
                .andExpect(status().isCreated())
                .andReturn();
        JsonNode firstTokens = objectMapper.readTree(registration.getResponse().getContentAsString());
        String oldAccessToken = firstTokens.get("accessToken").asText();
        String oldRefreshToken = firstTokens.get("refreshToken").asText();

        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + oldAccessToken))
                .andExpect(status().isOk());
        mockMvc.perform(get("/users").header("Authorization", "Bearer " + oldAccessToken))
                .andExpect(status().isOk());

        MvcResult refresh = mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsBytes(new AuthRequests.Refresh(oldRefreshToken))))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode rotatedTokens = objectMapper.readTree(refresh.getResponse().getContentAsString());
        String newRefreshToken = rotatedTokens.get("refreshToken").asText();
        String newAccessToken = rotatedTokens.get("accessToken").asText();
        assertThat(newRefreshToken).isNotEqualTo(oldRefreshToken);

        mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsBytes(new AuthRequests.Refresh(oldRefreshToken))))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + newAccessToken))
                .andExpect(status().isUnauthorized());

        MvcResult login = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"student1","password":"password123"}
                                """))
                .andExpect(status().isOk())
                .andReturn();
        String loginAccessToken = objectMapper.readTree(login.getResponse().getContentAsString())
                .get("accessToken").asText();
        mockMvc.perform(post("/auth/logout").header("Authorization", "Bearer " + loginAccessToken))
                .andExpect(status().isNoContent());
        mockMvc.perform(get("/users/me").header("Authorization", "Bearer " + loginAccessToken))
                .andExpect(status().isUnauthorized());
    }
}
