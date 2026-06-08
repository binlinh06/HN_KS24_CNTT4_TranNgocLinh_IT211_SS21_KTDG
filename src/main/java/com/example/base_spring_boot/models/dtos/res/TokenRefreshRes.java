package com.example.base_spring_boot.models.dtos.res;

import lombok.*;

@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class TokenRefreshRes {

    private String accessToken;

    private String refreshToken;
}