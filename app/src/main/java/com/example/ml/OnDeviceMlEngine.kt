package com.example.ml

import android.content.Context
import com.example.domain.model.MlPrediction
import com.example.domain.model.ModelMetricsSnapshot
import org.json.JSONArray
import org.json.JSONObject
import kotlin.math.exp
import kotlin.math.ln
import kotlin.math.max
import kotlin.math.sqrt

data class LinearTextModel(
    val modelName: String,
    val modelVersion: String,
    val algorithm: String,
    val vocabIndex: Map<String, Int>,
    val vocabList: List<String>,
    val idf: DoubleArray,
    val weights: DoubleArray,
    val bias: Double
)

data class NaiveBayesTextModel(
    val modelName: String,
    val modelVersion: String,
    val algorithm: String,
    val vocabIndex: Map<String, Int>,
    val vocabList: List<String>,
    val idf: DoubleArray,
    val logPriorPos: Double,
    val logPriorNeg: Double,
    val logLikPos: DoubleArray,
    val logLikNeg: DoubleArray
)

sealed class TreeNode {
    data class Leaf(val prob: Double) : TreeNode()
    data class Split(
        val featureIndex: Int,
        val threshold: Double,
        val left: TreeNode,
        val right: TreeNode
    ) : TreeNode()
}

data class RandomForestModel(
    val modelName: String,
    val modelVersion: String,
    val algorithm: String,
    val featureNames: List<String>,
    val suspiciousTlds: Set<String>,
    val suspiciousTokens: List<String>,
    val trees: List<TreeNode>
)

class OnDeviceMlEngine(
    private val smsModel: LinearTextModel,
    private val urlModel: RandomForestModel,
    private val emailModel: NaiveBayesTextModel,
    private val transcriptModel: LinearTextModel,
    val evaluationSnapshots: List<ModelMetricsSnapshot>
) {

    fun predictSms(text: String): MlPrediction = predictLinear(smsModel, text, positiveLabel = "Likely Scam SMS", negativeLabel = "Likely Legitimate SMS")

    fun predictTranscript(transcript: String): MlPrediction = predictLinear(transcriptModel, transcript, positiveLabel = "Likely Scam Call Script", negativeLabel = "Likely Legitimate Conversation")

    fun predictEmail(subject: String, body: String): MlPrediction {
        val combined = "$subject $body".trim()
        val vec = vectorizeTfIdf(combined, emailModel.vocabIndex, emailModel.idf)
        var lpPos = emailModel.logPriorPos
        var lpNeg = emailModel.logPriorNeg
        val contributions = ArrayList<Pair<String, Double>>()

        for ((idx, tfIdfVal) in vec) {
            val scaled = tfIdfVal * 3.0
            lpPos += scaled * emailModel.logLikPos[idx]
            lpNeg += scaled * emailModel.logLikNeg[idx]
            val delta = scaled * (emailModel.logLikPos[idx] - emailModel.logLikNeg[idx])
            if (delta > 0.05) {
                contributions.add(emailModel.vocabList[idx].replace('_', ' ') to delta)
            }
        }
        val maxLp = max(lpPos, lpNeg)
        val pPos = exp(lpPos - maxLp)
        val pNeg = exp(lpNeg - maxLp)
        val probability = (pPos / (pPos + pNeg)).coerceIn(0.0, 1.0)
        val topTokens = contributions.sortedByDescending { it.second }.take(5).map { "Token '${it.first}' (+${"%.2f".format(it.second)} log-odds)" }
        return MlPrediction(
            probability = probability,
            predictionLabel = if (probability >= 0.5) "Likely Phishing Email" else "Likely Legitimate Email",
            modelName = emailModel.modelName,
            modelVersion = emailModel.modelVersion,
            algorithm = emailModel.algorithm,
            topFeatures = topTokens
        )
    }

    fun predictUrl(rawUrl: String): Pair<MlPrediction, UrlFeatureExtraction> {
        val extraction = UrlFeatureExtractor.extract(
            rawUrl = rawUrl,
            suspiciousTlds = urlModel.suspiciousTlds,
            suspiciousTokens = urlModel.suspiciousTokens
        )
        var sumProb = 0.0
        for (tree in urlModel.trees) {
            sumProb += traverseTree(tree, extraction.vector)
        }
        val probability = if (urlModel.trees.isNotEmpty()) (sumProb / urlModel.trees.size).coerceIn(0.0, 1.0) else 0.5
        val featureReasons = buildList {
            if (extraction.isIpHost) add("Raw IPv4 host detected (${extraction.host})")
            if (!extraction.isHttps) add("Insecure HTTP scheme (no TLS)")
            if (extraction.hasAtSymbol) add("Contains '@' credential/host obfuscation")
            if (extraction.suspiciousTld) add("High-risk TLD in host (${extraction.host.substringAfterLast('.')})")
            if (extraction.subdomainCount >= 2) add("Excessive subdomains (${extraction.subdomainCount})")
            if (extraction.suspiciousTokenHits.isNotEmpty()) add("Phishing URL tokens: ${extraction.suspiciousTokenHits.take(4).joinToString(", ")}")
            if (extraction.vector[0] > 65) add("Long URL length (${extraction.vector[0].toInt()} chars)")
            if (extraction.hostEntropy >= 3.8) add("Elevated host entropy (${"%.2f".format(extraction.hostEntropy)})")
        }
        return MlPrediction(
            probability = probability,
            predictionLabel = if (probability >= 0.5) "Likely Phishing URL" else "Likely Benign URL",
            modelName = urlModel.modelName,
            modelVersion = urlModel.modelVersion,
            algorithm = urlModel.algorithm,
            topFeatures = featureReasons
        ) to extraction
    }

    private fun predictLinear(
        model: LinearTextModel,
        text: String,
        positiveLabel: String,
        negativeLabel: String
    ): MlPrediction {
        val vec = vectorizeTfIdf(text, model.vocabIndex, model.idf)
        var z = model.bias
        val contributions = ArrayList<Pair<String, Double>>()
        for ((idx, tfIdfVal) in vec) {
            val contrib = model.weights[idx] * tfIdfVal
            z += contrib
            if (contrib > 0.04) {
                contributions.add(model.vocabList[idx].replace('_', ' ') to contrib)
            }
        }
        val probability = sigmoid(z).coerceIn(0.0, 1.0)
        val topFeatures = contributions.sortedByDescending { it.second }.take(5).map {
            "Feature '${it.first}' (+${"%.2f".format(it.second)})"
        }
        return MlPrediction(
            probability = probability,
            predictionLabel = if (probability >= 0.5) positiveLabel else negativeLabel,
            modelName = model.modelName,
            modelVersion = model.modelVersion,
            algorithm = model.algorithm,
            topFeatures = topFeatures
        )
    }

    private fun vectorizeTfIdf(
        text: String,
        vocabIndex: Map<String, Int>,
        idf: DoubleArray
    ): Map<Int, Double> {
        val tokens = TextTokenizer.tokenize(text)
        val counts = HashMap<Int, Int>()
        for (tok in tokens) {
            val idx = vocabIndex[tok] ?: continue
            counts[idx] = (counts[idx] ?: 0) + 1
        }
        val vec = HashMap<Int, Double>(counts.size)
        var normSq = 0.0
        for ((idx, cnt) in counts) {
            val w = (1.0 + ln(cnt.toDouble())) * idf[idx]
            vec[idx] = w
            normSq += w * w
        }
        if (normSq > 0.0) {
            val invNorm = 1.0 / sqrt(normSq)
            for (idx in vec.keys.toList()) {
                vec[idx] = vec.getValue(idx) * invNorm
            }
        }
        return vec
    }

    private fun sigmoid(z: Double): Double {
        return if (z >= 0) {
            1.0 / (1.0 + exp(-z))
        } else {
            val ez = exp(z)
            ez / (1.0 + ez)
        }
    }

    private fun traverseTree(node: TreeNode, features: DoubleArray): Double {
        var current = node
        while (current is TreeNode.Split) {
            current = if (features[current.featureIndex] <= current.threshold) {
                current.left
            } else {
                current.right
            }
        }
        return (current as TreeNode.Leaf).prob
    }

    companion object {
        fun fromAssets(context: Context): OnDeviceMlEngine {
            val assets = context.assets
            fun readAsset(name: String): String =
                assets.open("models/$name").bufferedReader().use { it.readText() }

            return fromJsonStrings(
                smsJson = readAsset("sms_model.json"),
                urlJson = readAsset("url_model.json"),
                emailJson = readAsset("email_model.json"),
                transcriptJson = readAsset("transcript_model.json"),
                evalJson = readAsset("evaluation_report.json")
            )
        }

        fun fromJsonStrings(
            smsJson: String,
            urlJson: String,
            emailJson: String,
            transcriptJson: String,
            evalJson: String
        ): OnDeviceMlEngine {
            return OnDeviceMlEngine(
                smsModel = parseLinearModel(JSONObject(smsJson)),
                urlModel = parseRandomForestModel(JSONObject(urlJson)),
                emailModel = parseNaiveBayesModel(JSONObject(emailJson)),
                transcriptModel = parseLinearModel(JSONObject(transcriptJson)),
                evaluationSnapshots = parseEvaluationReport(JSONObject(evalJson))
            )
        }

        private fun parseLinearModel(json: JSONObject): LinearTextModel {
            val vocabArr = json.getJSONArray("vocab")
            val vocabList = List(vocabArr.length()) { vocabArr.getString(it) }
            val vocabIndex = HashMap<String, Int>(vocabList.size).apply {
                vocabList.forEachIndexed { idx, tok -> put(tok, idx) }
            }
            return LinearTextModel(
                modelName = json.getString("modelName"),
                modelVersion = json.getString("modelVersion"),
                algorithm = json.getString("algorithm"),
                vocabIndex = vocabIndex,
                vocabList = vocabList,
                idf = json.getJSONArray("idf").toDoubleArray(),
                weights = json.getJSONArray("weights").toDoubleArray(),
                bias = json.getDouble("bias")
            )
        }

        private fun parseNaiveBayesModel(json: JSONObject): NaiveBayesTextModel {
            val vocabArr = json.getJSONArray("vocab")
            val vocabList = List(vocabArr.length()) { vocabArr.getString(it) }
            val vocabIndex = HashMap<String, Int>(vocabList.size).apply {
                vocabList.forEachIndexed { idx, tok -> put(tok, idx) }
            }
            return NaiveBayesTextModel(
                modelName = json.getString("modelName"),
                modelVersion = json.getString("modelVersion"),
                algorithm = json.getString("algorithm"),
                vocabIndex = vocabIndex,
                vocabList = vocabList,
                idf = json.getJSONArray("idf").toDoubleArray(),
                logPriorPos = json.getDouble("logPriorPos"),
                logPriorNeg = json.getDouble("logPriorNeg"),
                logLikPos = json.getJSONArray("logLikPos").toDoubleArray(),
                logLikNeg = json.getJSONArray("logLikNeg").toDoubleArray()
            )
        }

        private fun parseRandomForestModel(json: JSONObject): RandomForestModel {
            val featArr = json.getJSONArray("featureNames")
            val features = List(featArr.length()) { featArr.getString(it) }
            val tldArr = json.getJSONArray("suspiciousTlds")
            val tlds = HashSet<String>().apply {
                for (i in 0 until tldArr.length()) add(tldArr.getString(i))
            }
            val tokArr = json.getJSONArray("suspiciousTokens")
            val tokens = List(tokArr.length()) { tokArr.getString(it) }
            val treesArr = json.getJSONArray("trees")
            val trees = List(treesArr.length()) { parseTreeNode(treesArr.getJSONObject(it)) }
            return RandomForestModel(
                modelName = json.getString("modelName"),
                modelVersion = json.getString("modelVersion"),
                algorithm = json.getString("algorithm"),
                featureNames = features,
                suspiciousTlds = tlds,
                suspiciousTokens = tokens,
                trees = trees
            )
        }

        private fun parseTreeNode(obj: JSONObject): TreeNode {
            return if (obj.getBoolean("leaf")) {
                TreeNode.Leaf(obj.getDouble("prob"))
            } else {
                TreeNode.Split(
                    featureIndex = obj.getInt("featureIndex"),
                    threshold = obj.getDouble("threshold"),
                    left = parseTreeNode(obj.getJSONObject("left")),
                    right = parseTreeNode(obj.getJSONObject("right"))
                )
            }
        }

        private fun parseEvaluationReport(json: JSONObject): List<ModelMetricsSnapshot> {
            val modelsObj = json.optJSONObject("models") ?: return emptyList()
            val list = ArrayList<ModelMetricsSnapshot>()
            for (key in modelsObj.keys()) {
                val entry = modelsObj.getJSONObject(key)
                val test = entry.getJSONObject("test_metrics")
                val cm = test.getJSONObject("confusion_matrix")
                list.add(
                    ModelMetricsSnapshot(
                        moduleKey = key,
                        algorithm = entry.getString("primary_algorithm"),
                        datasetCount = entry.getInt("dataset_records_deduplicated"),
                        testSamples = test.getInt("samples"),
                        accuracy = test.getDouble("accuracy"),
                        precision = test.getDouble("precision"),
                        recall = test.getDouble("recall"),
                        f1Score = test.getDouble("f1_score"),
                        falsePositiveRate = test.getDouble("false_positive_rate"),
                        falseNegativeRate = test.getDouble("false_negative_rate"),
                        tp = cm.getInt("tp"),
                        fp = cm.getInt("fp"),
                        tn = cm.getInt("tn"),
                        fn = cm.getInt("fn")
                    )
                )
            }
            return list
        }

        private fun JSONArray.toDoubleArray(): DoubleArray {
            return DoubleArray(length()) { getDouble(it) }
        }
    }
}
