export function useDirectoryStatus() {
  const registry = useRegistry()
  const published = computed(() => registry.data_source === 'published_snapshot')

  // A signed snapshot stays usable until a newer sequence replaces it.
  return { published, current: published }
}
