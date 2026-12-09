package ua.messenger.android

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.Typography
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.addPathNodes
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

// The look of the design's mobile screens ("Mobile · …" boards, colours from "Foundations").

object C {
    val window = Color(0xFFF4F5F7)
    val surface = Color.White
    val tint = Color(0xFFEEF0F3)
    val border = Color(0xFFC9CDD5)
    val line = Color(0xFFD7DAE0)
    val divider = Color(0xFFEEF0F3)
    val ink = Color(0xFF171A20)
    val ink2 = Color(0xFF4B5261)
    val accent = Color(0xFF1F4FD1)
    val accentTint = Color(0xFFE3E8F6)
    val disabled = Color(0xFF6B7280)
}

/** A status colour: text and dot, and tint. */
enum class Tone(val fg: Color, val bg: Color) {
    GOOD(Color(0xFF1B7F4C), Color(0xFFE3F3EA)),
    ATTENTION(Color(0xFF8A5A00), Color(0xFFFBF0D6)),
    BAD(Color(0xFFB42318), Color(0xFFFCE8E6)),
    NEUTRAL(C.ink2, C.tint),
}

/** The design's icons: 16 × 16 stroke paths, drawn in the content colour. */
enum class Glyph(val path: String) {
    PLUS("M8 3v10M3 8h10"),
    BACK("M10 3 5 8l5 5"),
    CLOSE("M4 4l8 8M12 4l-8 8"),
    CHECK("M3 8.5l3 3 7-7"),
    FILE("M4 2h5l3 3v9H4zM9 2v3h3"),
    SAVE("M8 2v8M4.5 6.5 8 10l3.5-3.5M2.5 11.5v1a1 1 0 0 0 1 1h9a1 1 0 0 0 1-1v-1"),
    REFRESH("M13 8a5 5 0 1 1-1.5-3.6M13 2.5v3h-3"),
    USERS("M2 13v-1a4 4 0 0 1 4-4h2a4 4 0 0 1 4 4v1M4.5 4.5a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0-5 0M12 8.5a2.5 2.5 0 0 0 0-5"),
    ME("M5.25 5a2.75 2.75 0 1 0 5.5 0a2.75 2.75 0 1 0-5.5 0M2.5 14v-.5A4.5 4.5 0 0 1 7 9h2a4.5 4.5 0 0 1 4.5 4.5v.5"),
    COPY(
        "M7 5.5h5a1.5 1.5 0 0 1 1.5 1.5v5a1.5 1.5 0 0 1-1.5 1.5h-5a1.5 1.5 0 0 1-1.5-1.5v-5a1.5 1.5 0 0 1 1.5-1.5z" +
            "M10.5 5.5v-2a1 1 0 0 0-1-1h-6a1 1 0 0 0-1 1v6a1 1 0 0 0 1 1h2",
    ),
    WRITE("M11 2.5l2.5 2.5L6 12.5H3.5V10z"),
    REPLY("M6.5 4 2.5 8l4 4M2.5 8h7a4 4 0 0 1 4 4v.5"),
    SEND("M14 2 2 7l5 2 2 5zM7 9l7-7"),
    INBOX("M2 9h3.5l1 2h3l1-2H14M3.5 3.5h9L14 9v3.5a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1V9z"),
    ATTACH("M10.5 4.5 5.8 9.2a2 2 0 1 0 2.8 2.8l5-5a3.3 3.3 0 0 0-4.7-4.7l-5.4 5.4"),
    PHONE("M6 1.5h4a1.5 1.5 0 0 1 1.5 1.5v10a1.5 1.5 0 0 1-1.5 1.5H6A1.5 1.5 0 0 1 4.5 13V3A1.5 1.5 0 0 1 6 1.5zM7 12h2"),
    SEARCH("M2.5 7a4.5 4.5 0 1 0 9 0a4.5 4.5 0 1 0-9 0M10.5 10.5l3 3"),
    TOKEN(
        "M3.5 5h9a1.5 1.5 0 0 1 1.5 1.5v4a1.5 1.5 0 0 1-1.5 1.5h-9A1.5 1.5 0 0 1 2 10.5v-4A1.5 1.5 0 0 1 3.5 5z" +
            "M5 5V3.5a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1V5",
    ),
    LOCK("M4.5 7h7a1.5 1.5 0 0 1 1.5 1.5v4a1.5 1.5 0 0 1-1.5 1.5h-7A1.5 1.5 0 0 1 3 12.5v-4A1.5 1.5 0 0 1 4.5 7zM5.5 7V5a2.5 2.5 0 0 1 5 0v2"),
    ;

    val vector: ImageVector by lazy {
        ImageVector.Builder(name, 16.dp, 16.dp, 16f, 16f).addPath(
            addPathNodes(path), stroke = SolidColor(Color.Black), strokeLineWidth = 1.6f,
            strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round,
        ).build()
    }
}

/** A decorative icon; the text beside it, or the button's label, says what it means. */
@Composable
fun GlyphIcon(glyph: Glyph, tint: Color = LocalContentColor.current, size: Dp = 18.dp) =
    Icon(glyph.vector, null, Modifier.size(size), tint)

/** A UserID, code or fingerprint as the design shows it: groups of 4. */
fun grouped(id: String) = id.chunked(4).joinToString(" ")

/** A message from the model is an error when it reports a failure; the rest are toasts. */
fun isError(text: String) = "failed" in text

private var sans: FontFamily? = null
private var mono: FontFamily? = null

/** IBM Plex from the app's assets: Sans for the interface, Mono for every identifier. */
@Composable
fun AppTheme(content: @Composable () -> Unit) {
    val assets = LocalContext.current.assets
    val s = sans ?: FontFamily(
        Font("IBMPlexSans-Regular.ttf", assets, FontWeight.Normal),
        Font("IBMPlexSans-Medium.ttf", assets, FontWeight.Medium),
        Font("IBMPlexSans-SemiBold.ttf", assets, FontWeight.SemiBold),
    ).also { sans = it }
    if (mono == null) {
        mono = FontFamily(Font("IBMPlexMono-Regular.ttf", assets), Font("IBMPlexMono-Medium.ttf", assets, FontWeight.Medium))
    }
    fun t(size: Int, line: Int, weight: FontWeight = FontWeight.Normal) =
        TextStyle(fontFamily = s, fontSize = size.sp, lineHeight = line.sp, fontWeight = weight, color = C.ink)
    MaterialTheme(
        colorScheme = lightColorScheme(primary = C.accent, background = C.surface, surface = C.surface, onSurface = C.ink),
        typography = Typography(
            headlineSmall = t(24, 30, FontWeight.SemiBold),
            titleLarge = t(22, 28, FontWeight.SemiBold),
            titleMedium = t(17, 24, FontWeight.SemiBold),
            bodyLarge = t(15, 22),
            bodyMedium = t(14, 20),
            bodySmall = t(13, 19),
            labelLarge = t(15, 22, FontWeight.Medium),
            labelMedium = t(12, 16, FontWeight.Medium),
            labelSmall = t(11, 16, FontWeight.SemiBold),
        ),
        content = content,
    )
}

/** Monospace for identifiers. */
val MONO: TextStyle
    get() = TextStyle(fontFamily = mono ?: FontFamily.Monospace, fontSize = 13.sp, lineHeight = 20.sp, color = C.ink)

private val SHAPE = RoundedCornerShape(14.dp)

/** A tap target in `shape`: the press ripple stays inside the shape. */
fun Modifier.tap(shape: Shape, enabled: Boolean = true, role: Role = Role.Button, onClick: () -> Unit) =
    clip(shape).clickable(enabled = enabled, role = role, onClick = onClick)

@Composable
private fun ButtonBox(
    text: String,
    enabled: Boolean,
    busy: Boolean,
    icon: Glyph?,
    bg: Color,
    fg: Color,
    edge: Color?,
    modifier: Modifier,
    onClick: () -> Unit,
) {
    val active = enabled && !busy
    Row(
        modifier.fillMaxWidth().height(52.dp)
            .background(if (active || busy) bg else C.divider, SHAPE)
            .then(if (edge != null) Modifier.border(1.dp, edge, SHAPE) else Modifier)
            .tap(SHAPE, active, onClick = onClick),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        val color = if (active || busy) fg else C.disabled
        if (busy) {
            CircularProgressIndicator(Modifier.size(20.dp), color, 2.dp)
        } else {
            icon?.let { GlyphIcon(it, color); Spacer(Modifier.width(8.dp)) }
            Text(text, color = color, style = MaterialTheme.typography.labelLarge.copy(fontSize = 16.sp))
        }
    }
}

@Composable
fun Primary(text: String, enabled: Boolean = true, busy: Boolean = false, icon: Glyph? = null, modifier: Modifier = Modifier, onClick: () -> Unit) =
    ButtonBox(text, enabled, busy, icon, C.accent, Color.White, null, modifier, onClick)

@Composable
fun Secondary(text: String, enabled: Boolean = true, icon: Glyph? = null, modifier: Modifier = Modifier, onClick: () -> Unit) =
    ButtonBox(text, enabled, false, icon, C.surface, C.ink, C.border, modifier, onClick)

/** Outlined red, never filled. */
@Composable
fun Destructive(text: String, enabled: Boolean = true, modifier: Modifier = Modifier, onClick: () -> Unit) =
    ButtonBox(text, enabled, false, null, C.surface, Tone.BAD.fg, C.border, modifier, onClick)

/** A text button in the accent colour, at least 44 dp tall. */
@Composable
fun Link(text: String, icon: Glyph? = null, enabled: Boolean = true, onClick: () -> Unit) {
    Row(
        Modifier.heightIn(min = 44.dp).tap(RoundedCornerShape(8.dp), enabled, onClick = onClick),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        icon?.let { GlyphIcon(it, C.accent, 16.dp) }
        Text(text, color = if (enabled) C.accent else C.disabled, style = MaterialTheme.typography.labelLarge)
    }
}

/** A round icon-only button; `label` names it for accessibility. */
@Composable
fun RoundButton(glyph: Glyph, label: String, filled: Boolean = false, enabled: Boolean = true, onClick: () -> Unit) {
    Box(
        Modifier.size(44.dp).background(if (filled) C.accent else C.window, CircleShape)
            .tap(CircleShape, enabled, onClick = onClick)
            .semantics { contentDescription = label },
        contentAlignment = Alignment.Center,
    ) { GlyphIcon(glyph, if (filled) Color.White else C.ink, 20.dp) }
}

@Composable
fun Chip(text: String, tone: Tone = Tone.NEUTRAL) {
    Row(
        Modifier.background(tone.bg, CircleShape).padding(horizontal = 10.dp, vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Box(Modifier.size(6.dp).background(tone.fg, CircleShape))
        Text(text, color = tone.fg, style = MaterialTheme.typography.labelMedium, maxLines = 1)
    }
}

@Composable
fun Avatar(name: String, size: Dp = 40.dp) {
    val initials = name.split(' ').filter { it.isNotBlank() }.take(2).joinToString("") { it.take(1).uppercase() }
    Box(Modifier.size(size).background(C.accentTint, CircleShape), contentAlignment = Alignment.Center) {
        Text(initials, color = C.accent, fontWeight = FontWeight.SemiBold, fontSize = if (size < 48.dp) 13.sp else 18.sp)
    }
}

@Composable
fun Label(text: String) = Text(text, color = C.ink2, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold)

@Composable
fun SectionLabel(text: String) =
    Text(text.uppercase(), color = C.ink2, style = MaterialTheme.typography.labelSmall, letterSpacing = 0.9.sp)

@Composable
fun Hint(text: String) = Text(text, color = C.ink2, style = MaterialTheme.typography.bodySmall)

/** A white card with a hairline border. */
@Composable
fun Card(modifier: Modifier = Modifier, gap: Dp = 12.dp, pad: Dp = 16.dp, content: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier.fillMaxWidth().background(C.surface, RoundedCornerShape(16.dp)).border(1.dp, C.line, RoundedCornerShape(16.dp)).padding(pad),
        verticalArrangement = Arrangement.spacedBy(gap),
        content = content,
    )
}

/** A label over its value. */
@Composable
fun Item(label: String, value: String, mono: Boolean = false) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        SectionLabel(label)
        Text(value, style = if (mono) MONO else MaterialTheme.typography.bodyLarge)
    }
}

/** A row of a list of facts or steps: the name, and where it stands. */
@Composable
fun FactRow(name: String, value: @Composable () -> Unit) {
    Row(Modifier.fillMaxWidth().heightIn(min = 32.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(name, Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
        value()
    }
}

/** A labelled text field; `grouped` shows the text in groups of 4 while it is typed without spaces. */
@Composable
fun Field(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
    password: Boolean = false,
    mono: Boolean = false,
    grouped: Boolean = false,
    lines: Int = 1,
    placeholder: String? = null,
    error: String? = null,
    keyboard: KeyboardType = KeyboardType.Text,
    onChange: (String) -> Unit,
) {
    val interaction = remember { MutableInteractionSource() }
    val focused by interaction.collectIsFocusedAsState()
    // the text as the keyboard knows it; when the caller changes what was typed (drops spaces,
    // lowercases), the keyboard is told, the cursor at the end, so the two do not drift apart
    var field by remember { mutableStateOf(TextFieldValue(value, TextRange(value.length))) }
    if (field.text != value) field = TextFieldValue(value, TextRange(value.length))
    Column(modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(
            if (error != null) "$label · $error" else label,
            color = if (error != null) Tone.BAD.fg else C.ink2,
            style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold,
        )
        BasicTextField(
            field,
            { next ->
                field = next
                if (next.text != value) onChange(next.text)
            },
            Modifier.fillMaxWidth(),
            singleLine = lines == 1,
            minLines = lines,
            textStyle = (if (mono) MONO.copy(fontSize = 15.sp, lineHeight = 22.sp) else MaterialTheme.typography.bodyLarge.copy(fontSize = 16.sp)).copy(color = C.ink),
            visualTransformation = when {
                password -> PasswordVisualTransformation()
                grouped -> GROUPED
                else -> VisualTransformation.None
            },
            // codes and UserIDs: no suggestions or autocorrect, which would fight the field's grouping
            keyboardOptions = KeyboardOptions(
                keyboardType = if (password || mono) KeyboardType.Password else keyboard,
                autoCorrectEnabled = !password && !mono,
            ),
            cursorBrush = SolidColor(C.accent),
            interactionSource = interaction,
            decorationBox = { inner ->
                val edge = when {
                    error != null -> Tone.BAD.fg
                    focused -> C.accent
                    else -> C.border
                }
                Box(
                    Modifier.fillMaxWidth().heightIn(min = 52.dp).background(C.surface, RoundedCornerShape(12.dp))
                        .border(1.dp, edge, RoundedCornerShape(12.dp)).padding(horizontal = 16.dp, vertical = 14.dp),
                    contentAlignment = Alignment.CenterStart,
                ) {
                    if (value.isEmpty() && placeholder != null) Text(placeholder, color = C.disabled, style = MaterialTheme.typography.bodyLarge)
                    inner()
                }
            },
        )
    }
}

private val GROUPED = VisualTransformation { text ->
    val n = text.length
    androidx.compose.ui.text.input.TransformedText(
        androidx.compose.ui.text.AnnotatedString(grouped(text.text)),
        object : androidx.compose.ui.text.input.OffsetMapping {
            override fun originalToTransformed(offset: Int) = if (offset == 0) 0 else offset + (offset - 1) / 4
            override fun transformedToOriginal(offset: Int) = minOf(n, offset - offset / 5)
        },
    )
}

/**
 * A change of screen: the new one fades in, sliding in a little from the right. Targets with the
 * same `key` are one screen, shown without a transition.
 */
@Composable
fun <T> Screens(target: T, key: (T) -> Any? = { it }, content: @Composable (T) -> Unit) = AnimatedContent(
    target, Modifier.fillMaxSize(),
    transitionSpec = { (fadeIn(tween(220)) + slideInHorizontally(tween(220)) { it / 10 }) togetherWith fadeOut(tween(150)) },
    contentKey = key, label = "screen",
) { content(it) }

/** A screen: the status bar's room, the top bar, the scrolling body, the bottom actions. */
@Composable
fun Screen(
    background: Color = C.surface,
    top: @Composable RowScope.() -> Unit,
    bottom: (@Composable ColumnScope.() -> Unit)? = null,
    scroll: Boolean = true,
    body: @Composable ColumnScope.() -> Unit,
) {
    Column(Modifier.fillMaxSize().background(background).statusBarsPadding().navigationBarsPadding().imePadding()) {
        Row(
            Modifier.fillMaxWidth().padding(start = 12.dp, end = 12.dp, top = 8.dp, bottom = 8.dp).heightIn(min = 52.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            content = top,
        )
        Column(
            Modifier.weight(1f).fillMaxWidth().then(if (scroll) Modifier.verticalScroll(rememberScrollState()) else Modifier)
                .padding(horizontal = 20.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
            content = body,
        )
        if (bottom != null) {
            Column(Modifier.fillMaxWidth().padding(start = 20.dp, end = 20.dp, bottom = 20.dp, top = 8.dp), verticalArrangement = Arrangement.spacedBy(10.dp), content = bottom)
        }
    }
}

/** A top bar's title, after the back button if any. */
@Composable
fun RowScope.TopTitle(text: String) =
    Text(text, Modifier.weight(1f).padding(start = 4.dp), style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)

/** The big title of a screen, with a line under it. */
@Composable
fun Title(text: String, sub: String? = null) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(text, style = MaterialTheme.typography.headlineSmall)
        sub?.let { Text(it, color = C.ink2, style = MaterialTheme.typography.bodyMedium) }
    }
}

/** A banner for an error or a notice, dismissed by tapping its close button. */
@Composable
fun Banner(text: String, tone: Tone, onDismiss: (() -> Unit)? = null) {
    Row(
        Modifier.fillMaxWidth().background(tone.bg, RoundedCornerShape(12.dp)).padding(start = 14.dp, top = 6.dp, bottom = 6.dp, end = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(text, Modifier.weight(1f).padding(vertical = 6.dp), color = tone.fg, style = MaterialTheme.typography.bodyMedium)
        onDismiss?.let {
            Box(Modifier.size(44.dp).tap(CircleShape, onClick = it).semantics { contentDescription = "Dismiss" }, contentAlignment = Alignment.Center) {
                GlyphIcon(Glyph.CLOSE, tone.fg, 16.dp)
            }
        }
    }
}

/** News for the user, not an error: a grey edge on the left, `glyph` and `text`. */
@Composable
fun Notice(text: String, glyph: Glyph) {
    val shape = RoundedCornerShape(14.dp)
    Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min).clip(shape).background(C.surface).border(1.dp, C.line, shape)) {
        Box(Modifier.width(4.dp).fillMaxHeight().background(C.disabled))
        Row(Modifier.padding(horizontal = 14.dp, vertical = 12.dp), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            GlyphIcon(glyph, C.ink2)
            Text(text, color = C.ink, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

/** The steps of a new identity: three bars and the step's name. */
@Composable
fun Stepper(step: Int, names: List<String>) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            names.indices.forEach { i ->
                Box(Modifier.weight(1f).height(4.dp).background(if (i <= step) C.accent else C.line, RoundedCornerShape(2.dp)))
            }
        }
        Text(
            "STEP ${step + 1} OF ${names.size} · ${names[step].uppercase()}",
            color = C.accent, style = MaterialTheme.typography.labelSmall, letterSpacing = 0.9.sp,
        )
    }
}
