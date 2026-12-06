import { Fragment } from 'react'

interface TemplatePreviewProps {
  template: string
}

/**
 * Renders a request template with §position§ markers highlighted.
 *
 * The template carries raw bytes from the captured request, i.e. content
 * controlled by the target. It must therefore never reach the DOM as HTML:
 * split() keeps the marker names as capture groups, so only those become
 * <mark> elements and everything else is rendered by React as a text node,
 * which is escaped automatically.
 */
export function TemplatePreview({ template }: TemplatePreviewProps) {
  const parts = template.split(/§([^§]+)§/g)

  return (
    <>
      {parts.map((part, i) =>
        i % 2 === 1 ? (
          <mark
            key={i}
            className="bg-purple-700 text-purple-200 rounded px-0.5"
          >
            §{part}§
          </mark>
        ) : (
          <Fragment key={i}>{part}</Fragment>
        )
      )}
      {/* Trailing space keeps the underlying textarea and its highlight
          overlay aligned on the last line. */}
      {' '}
    </>
  )
}
