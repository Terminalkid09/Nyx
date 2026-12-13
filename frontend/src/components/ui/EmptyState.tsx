import type { LucideIcon } from 'lucide-react'
import type { ReactNode } from 'react'

interface EmptyStateProps {
  icon: LucideIcon
  title: string
  description: string
  hint?: string
  action?: ReactNode
  compact?: boolean
  className?: string
}

/**
 * Shared empty state for list and table screens.
 *
 * A bare "No data" leaves the operator guessing whether the feature is broken,
 * the filter is too narrow or nothing has been captured yet. Every empty state
 * answers three questions: what is empty, why it can be empty and what to do
 * next. Screen-specific actions stay in the caller.
 */
export function EmptyState({
  icon: Icon,
  title,
  description,
  hint,
  action,
  compact = false,
  className = '',
}: EmptyStateProps) {
  return (
    <div
      role="status"
      className={`flex flex-col items-center justify-center text-center border border-dashed border-gray-800 rounded-xl ${
        compact ? 'px-4 py-8' : 'px-6 py-14'
      } ${className}`}
    >
      <Icon className={compact ? 'w-7 h-7 text-gray-700 mb-2' : 'w-10 h-10 text-gray-700 mb-3'} />
      <p className={`${compact ? 'text-xs' : 'text-sm'} text-gray-300 font-medium`}>{title}</p>
      <p className={`${compact ? 'text-[11px]' : 'text-xs'} text-gray-500 mt-1 max-w-md leading-5`}>
        {description}
      </p>
      {hint && (
        <p className="text-[10px] text-gray-600 mt-2 max-w-md leading-4">{hint}</p>
      )}
      {action && <div className="mt-4">{action}</div>}
    </div>
  )
}
