#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <security/pam_modules.h>
#include <security/pam_ext.h>
#include <curl/curl.h>
#include <argon2.h>

#define SHADOW_FILE "/home/ankit/os-ca/config/shadow"
#define BACKEND_URL "http://localhost:5000/verify-mfa"

// Function to read password from PAM
int get_password(pam_handle_t *pamh, int flags, const char **password) {
    int retval;
    retval = pam_get_item(pamh, PAM_AUTHTOK, (const void **)password);
    if (retval == PAM_SUCCESS && *password) {
        return PAM_SUCCESS;
    }
    
    // If not already available, prompt for it
    struct pam_message msg;
    const struct pam_message *msgp;
    struct pam_response *resp = NULL;
    struct pam_conv *conv;
    
    retval = pam_get_item(pamh, PAM_CONV, (const void **)&conv);
    if (retval != PAM_SUCCESS) return retval;
    
    msg.msg_style = PAM_PROMPT_ECHO_OFF;
    msg.msg = "Password: ";
    msgp = &msg;
    
    retval = conv->conv(1, &msgp, &resp, conv->appdata_ptr);
    if (retval != PAM_SUCCESS) return retval;
    
    if (resp) {
        if (resp->resp) {
            pam_set_item(pamh, PAM_AUTHTOK, resp->resp);
            *password = resp->resp;
            free(resp); // Don't free resp->resp as it's owned by PAM now? No, we set it. 
                        // Actually pam_set_item copies it? 
                        // Standard practice: pam_set_item copies, so we should free.
                        // But here we return pointer to it.
        } else {
            free(resp);
            return PAM_AUTH_ERR;
        }
    }
    return PAM_SUCCESS;
}

// Function to prompt for TOTP
int get_totp(pam_handle_t *pamh, char *totp_buffer, size_t buffer_size) {
    struct pam_message msg;
    const struct pam_message *msgp;
    struct pam_response *resp = NULL;
    struct pam_conv *conv;
    int retval;
    
    retval = pam_get_item(pamh, PAM_CONV, (const void **)&conv);
    if (retval != PAM_SUCCESS) return retval;
    
    msg.msg_style = PAM_PROMPT_ECHO_ON;
    msg.msg = "Enter MFA Code: ";
    msgp = &msg;
    
    retval = conv->conv(1, &msgp, &resp, conv->appdata_ptr);
    if (retval != PAM_SUCCESS) return retval;
    
    if (resp && resp->resp) {
        strncpy(totp_buffer, resp->resp, buffer_size - 1);
        totp_buffer[buffer_size - 1] = '\0';
        free(resp->resp);
        free(resp);
        return PAM_SUCCESS;
    }
    return PAM_AUTH_ERR;
}

// Verify password against shadow file
int verify_password_local(const char *username, const char *password) {
    FILE *fp = fopen(SHADOW_FILE, "r");
    if (!fp) return PAM_AUTH_ERR;
    
    char line[1024];
    char file_user[256];
    char file_hash[512];
    int found = 0;
    
    while (fgets(line, sizeof(line), fp)) {
        // Format: username:hash
        char *colon = strchr(line, ':');
        if (colon) {
            *colon = '\0';
            strcpy(file_user, line);
            strcpy(file_hash, colon + 1);
            // Remove newline
            file_hash[strcspn(file_hash, "\n")] = 0;
            
            if (strcmp(username, file_user) == 0) {
                found = 1;
                break;
            }
        }
    }
    fclose(fp);
    
    if (!found) return PAM_USER_UNKNOWN;
    
    int ret = argon2_verify(file_hash, password, strlen(password), Argon2_d);
    if (ret != ARGON2_OK) {
        // Try Argon2_id or i if d fails? 
        // The python argon2-cffi uses Argon2id by default usually.
        ret = argon2_verify(file_hash, password, strlen(password), Argon2_id);
    }
    
    return (ret == ARGON2_OK) ? PAM_SUCCESS : PAM_AUTH_ERR;
}

// Verify MFA via Backend
int verify_mfa_backend(const char *username, const char *token) {
    CURL *curl;
    CURLcode res;
    long http_code = 0;
    
    curl = curl_easy_init();
    if (!curl) return PAM_SYSTEM_ERR;
    
    char json_payload[512];
    snprintf(json_payload, sizeof(json_payload), "{\"username\": \"%s\", \"token\": \"%s\"}", username, token);
    
    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "Content-Type: application/json");
    
    curl_easy_setopt(curl, CURLOPT_URL, BACKEND_URL);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_payload);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    // For security in prod, enable SSL verification. Here localhost.
    
    res = curl_easy_perform(curl);
    
    if (res != CURLE_OK) {
        curl_easy_cleanup(curl);
        return PAM_AUTH_ERR;
    }
    
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
    curl_easy_cleanup(curl);
    
    if (http_code == 200) return PAM_SUCCESS;
    return PAM_AUTH_ERR;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    const char *username;
    const char *password;
    char totp[16];
    int retval;
    
    retval = pam_get_user(pamh, &username, NULL);
    if (retval != PAM_SUCCESS) return retval;
    
    // 1. Password Auth
    retval = get_password(pamh, flags, &password);
    if (retval != PAM_SUCCESS) return retval;
    
    retval = verify_password_local(username, password);
    if (retval != PAM_SUCCESS) {
        return PAM_AUTH_ERR;
    }
    
    // 2. MFA Auth
    retval = get_totp(pamh, totp, sizeof(totp));
    if (retval != PAM_SUCCESS) return retval;
    
    retval = verify_mfa_backend(username, totp);
    
    return retval;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    return PAM_SUCCESS;
}
