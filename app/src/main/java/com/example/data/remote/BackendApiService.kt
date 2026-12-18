package com.example.data.remote

import com.squareup.moshi.JsonClass
import com.squareup.moshi.Moshi
import com.squareup.moshi.kotlin.reflect.KotlinJsonAdapterFactory
import okhttp3.OkHttpClient
import retrofit2.Response
import retrofit2.Retrofit
import retrofit2.converter.moshi.MoshiConverterFactory
import retrofit2.http.Body
import retrofit2.http.DELETE
import retrofit2.http.Field
import retrofit2.http.FormUrlEncoded
import retrofit2.http.GET
import retrofit2.http.Header
import retrofit2.http.POST
import retrofit2.http.Path
import retrofit2.http.Query
import java.util.concurrent.TimeUnit

@JsonClass(generateAdapter = true)
data class BackendAnalyzeRequest(
    val source: String,
    val content: String,
    val subject: String? = null
)

@JsonClass(generateAdapter = true)
data class BackendAnalyzeResponse(
    val module: String,
    val prediction: String,
    val risk_category: String,
    val calibrated_score: Double,
    val model_version: String,
    val indicators: List<String>,
    val recommendations: List<String>
)

@JsonClass(generateAdapter = true)
data class BackendHealthResponse(
    val status: String,
    val models_loaded: Int,
    val database: String
)

interface ShieldGuardBackendApi {
    @GET("api/health")
    suspend fun getHealth(): Response<BackendHealthResponse>

    @POST("api/sms/analyze")
    suspend fun analyzeSms(@Body body: BackendAnalyzeRequest): Response<BackendAnalyzeResponse>

    @POST("api/url/analyze")
    suspend fun analyzeUrl(@Body body: BackendAnalyzeRequest): Response<BackendAnalyzeResponse>

    @POST("api/email/analyze")
    suspend fun analyzeEmail(@Body body: BackendAnalyzeRequest): Response<BackendAnalyzeResponse>

    @POST("api/call/analyze")
    suspend fun analyzeCall(@Body body: BackendAnalyzeRequest): Response<BackendAnalyzeResponse>

    @DELETE("api/history/{id}")
    suspend fun deleteHistory(@Path("id") id: String): Response<Unit>
}

@JsonClass(generateAdapter = true)
data class GoogleTokenResponse(
    val access_token: String,
    val expires_in: Int? = null,
    val token_type: String? = null,
    val scope: String? = null
)

@JsonClass(generateAdapter = true)
data class GmailListResponse(
    val messages: List<GmailMessageRef>? = null
)

@JsonClass(generateAdapter = true)
data class GmailMessageRef(
    val id: String,
    val threadId: String? = null
)

@JsonClass(generateAdapter = true)
data class GmailMessageDetail(
    val id: String,
    val snippet: String? = null,
    val payload: GmailPayload? = null
)

@JsonClass(generateAdapter = true)
data class GmailPayload(
    val headers: List<GmailHeader>? = null,
    val body: GmailBody? = null,
    val parts: List<GmailPart>? = null
)

@JsonClass(generateAdapter = true)
data class GmailHeader(
    val name: String,
    val value: String
)

@JsonClass(generateAdapter = true)
data class GmailBody(
    val data: String? = null
)

@JsonClass(generateAdapter = true)
data class GmailPart(
    val mimeType: String? = null,
    val body: GmailBody? = null
)

@JsonClass(generateAdapter = true)
data class GmailProfileResponse(
    val emailAddress: String
)

interface GoogleOAuthApi {
    @FormUrlEncoded
    @POST("token")
    suspend fun exchangeCode(
        @Field("client_id") clientId: String,
        @Field("code") code: String,
        @Field("code_verifier") codeVerifier: String,
        @Field("redirect_uri") redirectUri: String,
        @Field("grant_type") grantType: String = "authorization_code"
    ): Response<GoogleTokenResponse>
}

interface GmailRestApi {
    @GET("gmail/v1/users/me/profile")
    suspend fun getProfile(@Header("Authorization") bearer: String): Response<GmailProfileResponse>

    @GET("gmail/v1/users/me/messages")
    suspend fun listMessages(
        @Header("Authorization") bearer: String,
        @Query("maxResults") maxResults: Int = 10
    ): Response<GmailListResponse>

    @GET("gmail/v1/users/me/messages/{id}")
    suspend fun getMessage(
        @Header("Authorization") bearer: String,
        @Path("id") id: String,
        @Query("format") format: String = "full"
    ): Response<GmailMessageDetail>
}

object NetworkClientFactory {
    private val moshi: Moshi = Moshi.Builder()
        .addLast(KotlinJsonAdapterFactory())
        .build()

    private val okHttp: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(12, TimeUnit.SECONDS)
        .readTimeout(15, TimeUnit.SECONDS)
        .build()

    fun createBackendApi(baseUrl: String): ShieldGuardBackendApi? {
        val normalized = baseUrl.trim()
        if (!normalized.startsWith("https://") && !normalized.startsWith("http://10.0.2.2") && !normalized.startsWith("http://127.0.0.1")) {
            return null
        }
        val withSlash = if (normalized.endsWith("/")) normalized else "$normalized/"
        return runCatching {
            Retrofit.Builder()
                .baseUrl(withSlash)
                .client(okHttp)
                .addConverterFactory(MoshiConverterFactory.create(moshi))
                .build()
                .create(ShieldGuardBackendApi::class.java)
        }.getOrNull()
    }

    val googleOAuthApi: GoogleOAuthApi by lazy {
        Retrofit.Builder()
            .baseUrl("https://oauth2.googleapis.com/")
            .client(okHttp)
            .addConverterFactory(MoshiConverterFactory.create(moshi))
            .build()
            .create(GoogleOAuthApi::class.java)
    }

    val gmailRestApi: GmailRestApi by lazy {
        Retrofit.Builder()
            .baseUrl("https://gmail.googleapis.com/")
            .client(okHttp)
            .addConverterFactory(MoshiConverterFactory.create(moshi))
            .build()
            .create(GmailRestApi::class.java)
    }
}
