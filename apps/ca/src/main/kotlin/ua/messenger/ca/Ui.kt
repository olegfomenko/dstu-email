package ua.messenger.ca

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.LocalMinimumInteractiveComponentSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.Typography
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.addPathNodes
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.platform.Font
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import java.awt.FileDialog
import java.awt.Frame
import java.io.File

// The look both apps share (design "Foundations"); the user app holds a copy of this file.

object C {
    val window = Color(0xFFF4F5F7)
    val surface = Color.White
    val sidebar = Color(0xFFEEF0F3)
    val border = Color(0xFFC9CDD5)
    val line = Color(0xFFD7DAE0)
    val divider = Color(0xFFE3E5EA)
    val ink = Color(0xFF171A20)
    val ink2 = Color(0xFF4B5261)
    val accent = Color(0xFF1F4FD1)
    val accentTint = Color(0xFFE3E8F6)
    val disabled = Color(0xFF6B7280)
}

/** A status colour: text and dot, tint, and banner border. */
enum class Tone(val fg: Color, val bg: Color, val edge: Color) {
    GOOD(Color(0xFF1B7F4C), Color(0xFFE3F3EA), Color(0xFFA8D9BD)),
    ATTENTION(Color(0xFF8A5A00), Color(0xFFFBF0D6), Color(0xFFE8CF8A)),
    BAD(Color(0xFFB42318), Color(0xFFFCE8E6), Color(0xFFF0B4AE)),
    NEUTRAL(C.ink2, C.sidebar, C.line),
}

/** IBM Plex from the fonts/ resources: Sans for the interface, Mono for every identifier. */
val SANS = FontFamily(
    Font("IBMPlexSans-Regular.ttf", FontWeight.Normal),
    Font("IBMPlexSans-Medium.ttf", FontWeight.Medium),
    Font("IBMPlexSans-SemiBold.ttf", FontWeight.SemiBold),
)
private val PLEX_MONO = FontFamily(Font("IBMPlexMono-Regular.ttf"), Font("IBMPlexMono-Medium.ttf", FontWeight.Medium))

val MONO = TextStyle(fontFamily = PLEX_MONO, fontSize = 13.sp, lineHeight = 20.sp)

/** The design's icons: 16 × 16 stroke paths, drawn in the content colour. */
enum class Glyph(val path: String) {
    PLUS("M8 3v10M3 8h10"),
    BACK("M10 3 5 8l5 5"),
    CLOSE("M4 4l8 8M12 4l-8 8"),
    CHECK("M3 8.5l3 3 7-7"),
    WARNING("M8 2 14.5 13.5h-13zM8 6.5v3.5M8 12v.01"),
    ERROR("M1.5 8a6.5 6.5 0 1 0 13 0a6.5 6.5 0 1 0-13 0M5.5 5.5l5 5M10.5 5.5l-5 5"),
    FOLDER("M2 4.5A1.5 1.5 0 0 1 3.5 3h3l1.5 1.5h4.5A1.5 1.5 0 0 1 14 6v6a1.5 1.5 0 0 1-1.5 1.5h-9A1.5 1.5 0 0 1 2 12z"),
    SAVE("M8 2v8M4.5 6.5 8 10l3.5-3.5M2.5 11.5v1a1 1 0 0 0 1 1h9a1 1 0 0 0 1-1v-1"),
    UPLOAD("M8 10V2M4.5 5.5 8 2l3.5 3.5M2.5 10.5v2a1 1 0 0 0 1 1h9a1 1 0 0 0 1-1v-2"),
    REFRESH("M13 8a5 5 0 1 1-1.5-3.6M13 2.5v3h-3"),
    USERS("M2 13v-1a4 4 0 0 1 4-4h2a4 4 0 0 1 4 4v1M4.5 4.5a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0-5 0M12 8.5a2.5 2.5 0 0 0 0-5"),
    COPY(
        "M7 5.5h5a1.5 1.5 0 0 1 1.5 1.5v5a1.5 1.5 0 0 1-1.5 1.5h-5a1.5 1.5 0 0 1-1.5-1.5v-5a1.5 1.5 0 0 1 1.5-1.5z" +
            "M10.5 5.5v-2a1 1 0 0 0-1-1h-6a1 1 0 0 0-1 1v6a1 1 0 0 0 1 1h2",
    ),
    EYE("M1.5 8S4 3.5 8 3.5 14.5 8 14.5 8 12 12.5 8 12.5 1.5 8 1.5 8zM6 8a2 2 0 1 0 4 0a2 2 0 1 0-4 0"),
    EYE_OFF("M2 2l12 12M6.6 3.7A6.8 6.8 0 0 1 8 3.5C12 3.5 14.5 8 14.5 8a12 12 0 0 1-1.9 2.5M4.2 4.9C2.5 6.1 1.5 8 1.5 8S4 12.5 8 12.5a6.5 6.5 0 0 0 3-.7M6.6 6.6a2 2 0 0 0 2.8 2.8"),
    INBOX("M2 9h3.5l1 2h3l1-2H14M3.5 3.5h9L14 9v3.5a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1V9z"),
    SERVER(
        "M3 2.5h10a1 1 0 0 1 1 1v2.5a1 1 0 0 1-1 1h-10a1 1 0 0 1-1-1v-2.5a1 1 0 0 1 1-1z" +
            "M3 9h10a1 1 0 0 1 1 1v2.5a1 1 0 0 1-1 1h-10a1 1 0 0 1-1-1v-2.5a1 1 0 0 1 1-1zM4.5 4.75h.01M4.5 11.25h.01",
    ),
    TOKEN(
        "M3.5 5h9a1.5 1.5 0 0 1 1.5 1.5v4a1.5 1.5 0 0 1-1.5 1.5h-9A1.5 1.5 0 0 1 2 10.5v-4A1.5 1.5 0 0 1 3.5 5z" +
            "M5 5V3.5a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1V5M5 8.5h.01M8 8.5h.01M11 8.5h.01",
    ),
    ;

    val vector: ImageVector by lazy {
        ImageVector.Builder(name, 16.dp, 16.dp, 16f, 16f).addPath(
            addPathNodes(path), stroke = SolidColor(Color.Black), strokeLineWidth = 1.6f,
            strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round,
        ).build()
    }
}

/** A decorative icon; the text beside it says what it means. */
@Composable
fun GlyphIcon(glyph: Glyph, tint: Color = LocalContentColor.current, size: Dp = 16.dp) =
    Icon(glyph.vector, null, Modifier.size(size), tint)

/** A button's content: the icon, if any, before the label. */
@Composable
private fun ButtonLabel(text: String, icon: Glyph?) {
    if (icon != null) {
        GlyphIcon(icon)
        if (text.isNotEmpty()) Spacer(Modifier.width(6.dp))
    }
    Text(text)
}

/** A UserID as the design shows it: groups of 4. */
fun grouped(id: String) = id.chunked(4).joinToString(" ")

/** A message from a model is an error when it reports a failure; the rest are toasts. */
fun isError(text: String) = "failed" in text

@Composable
fun AppTheme(content: @Composable () -> Unit) {
    fun t(size: Int, line: Int, weight: FontWeight = FontWeight.Normal) =
        TextStyle(fontFamily = SANS, fontSize = size.sp, lineHeight = line.sp, fontWeight = weight)
    val body = t(14, 20)
    MaterialTheme(
        colorScheme = lightColorScheme(
            primary = C.accent, onPrimary = Color.White, primaryContainer = C.accentTint,
            background = C.window, surface = C.surface, onSurface = C.ink, onSurfaceVariant = C.ink2,
            outline = C.border, error = Tone.BAD.fg,
        ),
        typography = Typography(
            headlineSmall = t(24, 32, FontWeight.SemiBold),
            titleLarge = t(20, 28, FontWeight.SemiBold),
            titleMedium = t(15, 20, FontWeight.SemiBold),
            bodyLarge = body,
            bodyMedium = body,
            bodySmall = t(12, 16),
            labelLarge = t(14, 20, FontWeight.Medium),
            labelMedium = t(12, 16, FontWeight.Medium),
        ),
    ) {
        // a mouse-driven desktop app: no 48 dp touch padding, which misaligns buttons beside fields
        CompositionLocalProvider(LocalMinimumInteractiveComponentSize provides 0.dp, content = content)
    }
}

private val SHAPE = RoundedCornerShape(8.dp)
private val PAD = PaddingValues(horizontal = 16.dp)
private val HEIGHT = Modifier.defaultMinSize(minHeight = 36.dp)

/** The one filled button of a screen; a spinner replaces the label while `busy`. */
@Composable
fun Primary(
    text: String,
    enabled: Boolean = true,
    busy: Boolean = false,
    modifier: Modifier = Modifier,
    icon: Glyph? = null,
    onClick: () -> Unit,
) {
    Button(
        onClick, modifier.then(HEIGHT), enabled && !busy, SHAPE, contentPadding = PAD,
        colors = ButtonDefaults.buttonColors(disabledContainerColor = C.divider, disabledContentColor = C.disabled),
    ) {
        if (busy) CircularProgressIndicator(Modifier.size(16.dp), C.disabled, 2.dp) else ButtonLabel(text, icon)
    }
}

@Composable
fun Secondary(text: String, enabled: Boolean = true, modifier: Modifier = Modifier, icon: Glyph? = null, onClick: () -> Unit) {
    OutlinedButton(
        onClick, modifier.then(HEIGHT), enabled, SHAPE, border = BorderStroke(1.dp, C.border), contentPadding = PAD,
        colors = ButtonDefaults.outlinedButtonColors(contentColor = C.ink),
    ) { ButtonLabel(text, icon) }
}

/** Outlined red, never filled. */
@Composable
fun Destructive(text: String, enabled: Boolean = true, onClick: () -> Unit) {
    OutlinedButton(
        onClick, HEIGHT, enabled, SHAPE, border = BorderStroke(1.dp, C.border), contentPadding = PAD,
        colors = ButtonDefaults.outlinedButtonColors(contentColor = Tone.BAD.fg),
    ) { Text(text) }
}

@Composable
fun Quiet(text: String, enabled: Boolean = true, icon: Glyph? = null, onClick: () -> Unit) {
    TextButton(onClick, HEIGHT, enabled, SHAPE, contentPadding = PaddingValues(horizontal = 12.dp)) { ButtonLabel(text, icon) }
}

/** An icon-only button; `description` names it for accessibility. */
@Composable
fun IconAction(glyph: Glyph, description: String, enabled: Boolean = true, onClick: () -> Unit) {
    TextButton(onClick, Modifier.size(28.dp), enabled, SHAPE, contentPadding = PaddingValues(0.dp)) {
        Icon(glyph.vector, description, Modifier.size(14.dp), C.ink2)
    }
}

@Composable
fun Label(text: String, color: Color = C.ink2) =
    Text(text, color = color, style = MaterialTheme.typography.labelMedium)

@Composable
fun SectionLabel(text: String) = Text(
    text.uppercase(), color = C.ink2, fontSize = 11.sp, lineHeight = 16.sp, fontWeight = FontWeight.SemiBold,
    letterSpacing = 0.08.em,
)

@Composable
fun Hint(text: String) = Text(text, color = C.ink2, style = MaterialTheme.typography.bodySmall)

/** A text field, labelled unless `label` is null; `error` turns it red and extends the label. */
@Composable
fun Field(
    label: String?,
    value: String,
    modifier: Modifier = Modifier,
    password: Boolean = false,
    mono: Boolean = false,
    error: String? = null,
    placeholder: String? = null,
    singleLine: Boolean = true,
    onChange: (String) -> Unit,
) {
    val interaction = remember { MutableInteractionSource() }
    val focused by interaction.collectIsFocusedAsState()
    Column(modifier, verticalArrangement = Arrangement.spacedBy(4.dp)) {
        if (label != null) Label(if (error != null) "$label · $error" else label, if (error != null) Tone.BAD.fg else C.ink2)
        BasicTextField(
            value, onChange, Modifier.fillMaxWidth().then(if (singleLine) Modifier else Modifier.weight(1f)),
            singleLine = singleLine,
            textStyle = (if (mono) MONO else MaterialTheme.typography.bodyMedium).copy(color = C.ink),
            visualTransformation = if (password) PasswordVisualTransformation() else VisualTransformation.None,
            cursorBrush = SolidColor(C.accent),
            interactionSource = interaction,
            decorationBox = { inner ->
                val edge = when {
                    error != null -> Tone.BAD.fg
                    focused -> C.accent
                    else -> C.border
                }
                Box(
                    Modifier.fillMaxWidth().then(if (singleLine) Modifier else Modifier.fillMaxSize())
                        .defaultMinSize(minHeight = 36.dp).background(C.surface, SHAPE)
                        .border(1.dp, edge, SHAPE).padding(horizontal = 12.dp, vertical = 8.dp),
                ) {
                    if (value.isEmpty() && placeholder != null) Text(placeholder, color = C.disabled)
                    inner()
                }
            },
        )
    }
}

/** A path field with a chooser for a folder, or a file to open; chosen paths are absolute. */
@Composable
fun FolderField(label: String, value: String, folder: Boolean = true, onChange: (String) -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Label(label)
        // the label sits above, so the field and the button centre on one line
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Field(null, value, Modifier.weight(1f), mono = true, onChange = onChange)
            Secondary("Choose…") { choose(label, folder)?.let { onChange(it.absolutePath) } }
        }
    }
}

/** A toggle in a row of filters. */
@Composable
fun FilterChip(text: String, selected: Boolean, onClick: () -> Unit) {
    Box(
        Modifier.background(if (selected) C.accentTint else C.surface, CircleShape)
            .border(1.dp, if (selected) C.accent else C.line, CircleShape)
            .clickable(onClick = onClick).padding(horizontal = 10.dp, vertical = 4.dp),
    ) { Text(text, color = if (selected) C.accent else C.ink2, style = MaterialTheme.typography.labelMedium) }
}

/** A status pill. */
@Composable
fun Chip(text: String, tone: Tone) {
    Row(
        Modifier.background(tone.bg, CircleShape).padding(horizontal = 8.dp, vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Box(Modifier.size(6.dp).background(tone.fg, CircleShape))
        Text(text, color = tone.fg, style = MaterialTheme.typography.labelMedium)
    }
}

/** A state that stays until an action resolves it; the action sits inside. */
@Composable
fun Banner(text: String, tone: Tone, action: String? = null, onAction: () -> Unit = {}, onDismiss: (() -> Unit)? = null) {
    Row(
        Modifier.fillMaxWidth().background(tone.bg, RoundedCornerShape(10.dp))
            .border(1.dp, tone.edge, RoundedCornerShape(10.dp)).padding(horizontal = 12.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        when (tone) {
            Tone.GOOD -> Glyph.CHECK
            Tone.ATTENTION -> Glyph.WARNING
            Tone.BAD -> Glyph.ERROR
            Tone.NEUTRAL -> Glyph.SERVER
        }.let { GlyphIcon(it, tone.fg) }
        Text(text, Modifier.weight(1f).padding(vertical = 4.dp), color = tone.fg, fontSize = 13.sp, lineHeight = 18.sp)
        if (action != null) {
            OutlinedButton(
                onAction, Modifier.height(28.dp), shape = RoundedCornerShape(6.dp),
                border = BorderStroke(1.dp, tone.fg), contentPadding = PaddingValues(horizontal = 10.dp),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = tone.fg),
            ) { Text(action, style = MaterialTheme.typography.labelMedium) }
        }
        if (onDismiss != null) {
            TextButton(onDismiss, Modifier.height(28.dp), contentPadding = PaddingValues(horizontal = 8.dp)) {
                Text("Dismiss", color = tone.fg, style = MaterialTheme.typography.labelMedium)
            }
        }
    }
}

/** A transient outcome, bottom right. */
@Composable
fun Toast(text: String, modifier: Modifier, onDismiss: () -> Unit) {
    Row(
        modifier.width(360.dp).background(C.ink, RoundedCornerShape(10.dp)).padding(start = 12.dp, end = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        GlyphIcon(Glyph.CHECK, Color.White)
        Text(text, Modifier.weight(1f).padding(vertical = 10.dp), color = Color.White, fontSize = 13.sp, lineHeight = 18.sp)
        TextButton(onDismiss) { GlyphIcon(Glyph.CLOSE, C.border) }
    }
}

/** White card with a hairline border. */
@Composable
fun Panel(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier.background(C.surface, RoundedCornerShape(10.dp)).border(1.dp, C.line, RoundedCornerShape(10.dp)),
        content = content,
    )
}

/** The window's top bar. */
@Composable
fun TopBar(content: @Composable RowScope.() -> Unit) {
    Column {
        Row(
            Modifier.fillMaxWidth().height(44.dp).background(C.surface).padding(horizontal = 16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            content = content,
        )
        Rule()
    }
}

/** A hairline across the width. */
@Composable
fun Rule(color: Color = C.divider) = Box(Modifier.fillMaxWidth().height(1.dp).background(color))

/** A row of a table, its header too; cells set their own widths. */
@Composable
fun TableRow(vertical: Dp = 8.dp, content: @Composable RowScope.() -> Unit) = Row(
    Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = vertical),
    verticalAlignment = Alignment.CenterVertically,
    horizontalArrangement = Arrangement.spacedBy(12.dp),
    content = content,
)

/** An identifier grouped by 4 and selectable, with a button that copies it without spaces. */
@Composable
fun CopyText(text: String, description: String, modifier: Modifier = Modifier, color: Color = C.ink, copy: Boolean = true) {
    val clipboard = LocalClipboardManager.current
    Row(modifier, verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        SelectionContainer(Modifier.weight(1f, fill = false)) { Text(grouped(text), color = color, style = MONO) }
        if (copy) IconAction(Glyph.COPY, description) { clipboard.setText(AnnotatedString(text)) }
    }
}

/** "Back / title" at the left of a top bar. */
@Composable
fun Breadcrumb(back: String?, title: String, onBack: () -> Unit = {}) {
    if (back != null) {
        Row(Modifier.clickable(onClick = onBack), verticalAlignment = Alignment.CenterVertically) {
            GlyphIcon(Glyph.BACK, C.accent)
            Spacer(Modifier.width(6.dp))
            Text(back, color = C.accent, fontSize = 13.sp, fontWeight = FontWeight.Medium)
        }
        Text("/", color = C.border, fontSize = 13.sp)
    }
    Text(title, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
}

@Composable
fun NavItem(text: String, icon: Glyph?, count: Int?, selected: Boolean, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().height(36.dp).background(if (selected) C.accentTint else Color.Transparent, SHAPE)
            .clickable(onClick = onClick).padding(horizontal = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        val ink = if (selected) C.accent else C.ink
        icon?.let { GlyphIcon(it, ink) }
        Text(text, Modifier.weight(1f), color = ink, fontWeight = FontWeight.Medium)
        count?.let { Text("$it", color = C.ink2, style = MaterialTheme.typography.bodySmall) }
    }
}

/** The left sidebar. */
@Composable
fun Sidebar(content: @Composable ColumnScope.() -> Unit) {
    Row {
        Column(
            Modifier.width(240.dp).fillMaxSize().background(C.sidebar).padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
            content = content,
        )
        Box(Modifier.width(1.dp).fillMaxSize().background(C.divider))
    }
}

/** A start-screen choice. */
@Composable
fun ChoiceCard(text: String, icon: Glyph, primary: Boolean, modifier: Modifier, onClick: () -> Unit) {
    Column(
        modifier.background(C.surface, RoundedCornerShape(12.dp)).border(1.dp, C.border, RoundedCornerShape(12.dp))
            .clickable(onClick = onClick).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Box(
            Modifier.size(36.dp).background(if (primary) C.accentTint else C.sidebar, SHAPE),
            contentAlignment = Alignment.Center,
        ) { GlyphIcon(icon, if (primary) C.accent else C.ink2, 18.dp) }
        Text(text, style = MaterialTheme.typography.titleMedium)
    }
}

/** A sheet over the screen; the scrim swallows clicks. */
@Composable
fun Sheet(title: String, onClose: () -> Unit, width: Dp = 520.dp, content: @Composable ColumnScope.() -> Unit) {
    Box(
        Modifier.fillMaxSize().background(Color(0x66171A20))
            .clickable(remember { MutableInteractionSource() }, indication = null) {},
        contentAlignment = Alignment.Center,
    ) {
        Column(
            Modifier.width(width).background(C.surface, RoundedCornerShape(12.dp)).padding(24.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(title, Modifier.weight(1f), style = MaterialTheme.typography.titleLarge)
                TextButton(onClose) { GlyphIcon(Glyph.CLOSE, C.ink2) }
            }
            content()
        }
    }
}

/**
 * The native macOS dialog: a folder with `folder` (it can make a new one), else a file to open, or
 * with `save` a file name to write, `name` suggested; the path is absolute, `null` if cancelled.
 */
fun choose(title: String, folder: Boolean = false, save: Boolean = false, name: String? = null): File? {
    System.setProperty("apple.awt.fileDialogForDirectories", folder.toString())
    val dialog = FileDialog(null as Frame?, title, if (save) FileDialog.SAVE else FileDialog.LOAD)
    name?.let { dialog.file = File(it).name }
    dialog.isVisible = true
    val file = dialog.file ?: return null
    return File(dialog.directory, file).absoluteFile
}
