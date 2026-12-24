// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package com.tailscale.ipn.ui.view

// TODO(angott): must mention usage of com.patrykandpatrick.vico library in LICENSES
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.SizeTransform
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.patrykandpatrick.vico.compose.cartesian.CartesianChartHost
import com.patrykandpatrick.vico.compose.cartesian.Zoom
import com.patrykandpatrick.vico.compose.cartesian.axis.HorizontalAxis
import com.patrykandpatrick.vico.compose.cartesian.axis.VerticalAxis
import com.patrykandpatrick.vico.compose.cartesian.axis.rememberAxisGuidelineComponent
import com.patrykandpatrick.vico.compose.cartesian.data.CartesianChartModel
import com.patrykandpatrick.vico.compose.cartesian.data.CartesianValueFormatter
import com.patrykandpatrick.vico.compose.cartesian.data.LineCartesianLayerModel
import com.patrykandpatrick.vico.compose.cartesian.layer.LineCartesianLayer
import com.patrykandpatrick.vico.compose.cartesian.layer.rememberLine
import com.patrykandpatrick.vico.compose.cartesian.layer.rememberLineCartesianLayer
import com.patrykandpatrick.vico.compose.cartesian.rememberCartesianChart
import com.patrykandpatrick.vico.compose.cartesian.rememberVicoScrollState
import com.patrykandpatrick.vico.compose.cartesian.rememberVicoZoomState
import com.patrykandpatrick.vico.compose.common.Fill
import com.patrykandpatrick.vico.compose.common.Insets
import com.patrykandpatrick.vico.compose.common.ProvideVicoTheme
import com.patrykandpatrick.vico.compose.common.component.rememberShapeComponent
import com.patrykandpatrick.vico.compose.common.component.rememberTextComponent
import com.patrykandpatrick.vico.compose.m3.common.rememberM3VicoTheme
import com.tailscale.ipn.R
import com.tailscale.ipn.ui.model.Tailcfg
import com.tailscale.ipn.ui.util.ConnectionMode
import com.tailscale.ipn.ui.viewModel.PingViewModel
import java.text.DecimalFormat

@Composable
fun PingView(model: PingViewModel = viewModel()) {
  val connectionMode: ConnectionMode by
      model.connectionMode.collectAsState(initial = ConnectionMode.NotConnected())
  val peer: Tailcfg.Node? by model.peer.collectAsState()
  val lastLatencyValue: String by model.lastLatencyValue.collectAsState()
  val pingValues: List<Double> by model.latencyValues.collectAsState()
  val errorMessage: String? by model.errorMessage.collectAsState()

  Column(
      verticalArrangement = Arrangement.spacedBy(16.dp),
      modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp).padding(bottom = 36.dp)) {
        Row {
          Column {
            Text(
                stringResource(R.string.pinging_node_name, peer?.ComputedName ?: "???"),
                fontStyle = MaterialTheme.typography.titleLarge.fontStyle,
                fontWeight = FontWeight.Bold)
            if (pingValues.isNotEmpty()) {
              AnimatedContent(targetState = connectionMode, contentKey = { it.contentKey() }) {
                  targetConnectionMode ->
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                  Icon(
                      painter = painterResource(id = targetConnectionMode.iconDrawable()),
                      contentDescription = null,
                      tint = targetConnectionMode.color())
                  Text(
                      targetConnectionMode.titleString(),
                      fontSize = MaterialTheme.typography.bodySmall.fontSize,
                      color = targetConnectionMode.color())
                }
              }
            }
          }

          AnimatedContent(
              targetState = lastLatencyValue,
              transitionSpec = {
                // The new value slides down and fades in, while the previous value slides down
                // and fades out.
                (slideInVertically { height -> -height } + fadeIn())
                    .togetherWith(slideOutVertically { height -> height } + fadeOut())
                    .using(SizeTransform(clip = false))
              }) { latency ->
                Text(
                    latency,
                    fontFamily = FontFamily.Monospace,
                    fontSize = MaterialTheme.typography.titleLarge.fontSize,
                    textAlign = TextAlign.Right,
                    modifier = Modifier.fillMaxWidth())
              }
        }

        if (pingValues.isNotEmpty()) {
          val chartModel =
              remember(pingValues) {
                CartesianChartModel(
                    LineCartesianLayerModel.build {
                      series(x = (1..pingValues.size).toList(), y = pingValues)
                    })
              }
          ProvideVicoTheme(rememberM3VicoTheme()) {
            val lineColor = MaterialTheme.colorScheme.primary
            val axisLabelStyle =
                TextStyle(
                    color = MaterialTheme.colorScheme.secondary,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace)
            val axisGuideline =
                rememberAxisGuidelineComponent(
                    fill = Fill(MaterialTheme.colorScheme.secondaryContainer))
            CartesianChartHost(
                chart =
                    rememberCartesianChart(
                        rememberLineCartesianLayer(
                            LineCartesianLayer.LineProvider.series(
                                LineCartesianLayer.rememberLine(
                                    fill = LineCartesianLayer.LineFill.single(Fill(lineColor)),
                                    areaFill =
                                        LineCartesianLayer.AreaFill.single(
                                            Fill(
                                                Brush.verticalGradient(
                                                    listOf(
                                                        lineColor.copy(alpha = 0.5f),
                                                        lineColor.copy(alpha = 0f))))),
                                    pointProvider =
                                        LineCartesianLayer.PointProvider.single(
                                            LineCartesianLayer.Point(
                                                rememberShapeComponent(
                                                    fill =
                                                        Fill(MaterialTheme.colorScheme.background),
                                                    shape = CircleShape,
                                                    strokeFill =
                                                        Fill(MaterialTheme.colorScheme.surfaceTint),
                                                    strokeThickness = 2.dp),
                                                size = 10.dp)),
                                    interpolator = LineCartesianLayer.Interpolator.cubic()))),
                        startAxis =
                            VerticalAxis.rememberStart(
                                label =
                                    rememberTextComponent(
                                        style = axisLabelStyle, padding = Insets(end = 8.dp)),
                                guideline = axisGuideline,
                                valueFormatter =
                                    remember {
                                      val format = DecimalFormat("#;−#")
                                      CartesianValueFormatter { _, value, _ ->
                                        format.format(value) + " ms"
                                      }
                                    },
                                itemPlacer = remember { VerticalAxis.ItemPlacer.count({ 5 }) }),
                        bottomAxis =
                            HorizontalAxis.rememberBottom(
                                label = rememberTextComponent(style = axisLabelStyle),
                                guideline = axisGuideline,
                                itemPlacer =
                                    remember {
                                      HorizontalAxis.ItemPlacer.aligned(
                                          addExtremeLabelPadding = false)
                                    })),
                model = chartModel,
                // Every ping stays in view: the chart fits its content instead of scrolling.
                scrollState = rememberVicoScrollState(scrollEnabled = false),
                zoomState = rememberVicoZoomState(zoomEnabled = false, initialZoom = Zoom.Content),
            )
          }
        } else {
          errorMessage?.also { error ->
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement =
                    Arrangement.spacedBy(6.dp, alignment = Alignment.CenterVertically),
                modifier = Modifier.fillMaxWidth().height(200.dp)) {
                  Icon(
                      painter = painterResource(id = R.drawable.warning),
                      modifier = Modifier.size(48.dp),
                      contentDescription = null,
                      tint = Color.Red)
                  Text(
                      stringResource(id = R.string.pingFailed),
                      fontSize = MaterialTheme.typography.titleMedium.fontSize,
                      fontFamily = MaterialTheme.typography.titleMedium.fontFamily,
                      fontWeight = FontWeight.Bold,
                      textAlign = TextAlign.Center,
                      color = Color.Red)
                  Text(
                      error,
                      textAlign = TextAlign.Center,
                      color = Color.Red,
                  )
                }
          }
              ?: run {
                Column(
                    modifier = Modifier.fillMaxWidth().height(200.dp),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally) {
                      TailscaleLogoView(
                          true, usesOnBackgroundColors = false, Modifier.size(36.dp).alpha(0.4f))
                    }
              }
        }
      }
}

fun Double.roundedString(decimals: Int): String = "%.${decimals}f".format(this)
